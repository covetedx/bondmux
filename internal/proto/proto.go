package proto

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	MagicHeader  = "BMUX01"
	MaxFrameBody = 131072 + 64
	ChunkSize    = 64 * 1024
)

const (
	FrameOpen      uint8 = 1
	FrameOpenOK    uint8 = 2
	FrameOpenErr   uint8 = 3
	FrameData      uint8 = 4
	FrameAck       uint8 = 5
	FrameWinUpdate uint8 = 6
	FrameFin       uint8 = 7
	FrameRst       uint8 = 8
	FramePing      uint8 = 9
	FramePong      uint8 = 10
)

type DialOptions struct {
	SocksAddr     string
	InterfaceName string
	LocalBindIP   string
	TargetAddr    string
	Timeout       time.Duration
}

func WriteFrame(w io.Writer, fType uint8, streamID uint32, body []byte) error {
	if len(body) > MaxFrameBody {
		return fmt.Errorf("frame body too large: %d", len(body))
	}
	buf := make([]byte, 9+len(body))
	buf[0] = fType
	binary.BigEndian.PutUint32(buf[1:5], streamID)
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(body)))
	copy(buf[9:], body)
	_, err := w.Write(buf)
	return err
}

func ReadFrame(r io.Reader) (uint8, uint32, []byte, error) {
	var hdr [9]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	fType := hdr[0]
	streamID := binary.BigEndian.Uint32(hdr[1:5])
	bodyLen := binary.BigEndian.Uint32(hdr[5:9])
	if bodyLen > MaxFrameBody {
		return 0, 0, nil, fmt.Errorf("invalid frame body length: %d", bodyLen)
	}
	var body []byte
	if bodyLen > 0 {
		body = make([]byte, bodyLen)
		if _, err := io.ReadFull(r, body); err != nil {
			return 0, 0, nil, err
		}
	}
	return fType, streamID, body, nil
}

func HashToken(token string) [32]byte {
	return sha256.Sum256([]byte("bondmux-auth:" + token))
}

func ClientHandshake(conn net.Conn, token string, sessionID [16]byte, legName string, pipeLabel string) error {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})

	if len(legName) > 64 {
		legName = legName[:64]
	}
	if len(pipeLabel) > 64 {
		pipeLabel = pipeLabel[:64]
	}
	tokHash := HashToken(token)
	pkt := make([]byte, 6+32+16+1+len(legName)+1+len(pipeLabel))
	off := 0
	copy(pkt[off:], []byte(MagicHeader))
	off += 6
	copy(pkt[off:], tokHash[:])
	off += 32
	copy(pkt[off:], sessionID[:])
	off += 16
	pkt[off] = uint8(len(legName))
	off++
	copy(pkt[off:], []byte(legName))
	off += len(legName)
	pkt[off] = uint8(len(pipeLabel))
	off++
	copy(pkt[off:], []byte(pipeLabel))

	if _, err := conn.Write(pkt); err != nil {
		return err
	}
	var resp [1]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	if resp[0] != 0x00 {
		return errors.New("authentication rejected by server")
	}
	return nil
}

func ServerHandshake(conn net.Conn, expectedToken string) ([16]byte, string, string, error) {
	var sid [16]byte
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})

	var fixed [6 + 32 + 16 + 1]byte
	if _, err := io.ReadFull(conn, fixed[:]); err != nil {
		return sid, "", "", err
	}
	if string(fixed[0:6]) != MagicHeader {
		return sid, "", "", errors.New("invalid magic header")
	}
	expHash := HashToken(expectedToken)
	if subtle.ConstantTimeCompare(fixed[6:38], expHash[:]) != 1 {
		_, _ = conn.Write([]byte{0x01})
		return sid, "", "", errors.New("invalid auth token")
	}
	copy(sid[:], fixed[38:54])

	legLen := int(fixed[54])
	if legLen > 64 {
		return sid, "", "", errors.New("leg name too long")
	}
	legBuf := make([]byte, legLen+1)
	if _, err := io.ReadFull(conn, legBuf); err != nil {
		return sid, "", "", err
	}
	legName := string(legBuf[:legLen])
	labelLen := int(legBuf[legLen])
	if labelLen > 64 {
		return sid, "", "", errors.New("label too long")
	}
	labelBuf := make([]byte, labelLen)
	if labelLen > 0 {
		if _, err := io.ReadFull(conn, labelBuf); err != nil {
			return sid, "", "", err
		}
	}
	if _, err := conn.Write([]byte{0x00}); err != nil {
		return sid, "", "", err
	}
	return sid, legName, string(labelBuf), nil
}

func GenerateSelfSignedTLS() (certPEM, keyPEM, pin string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", "", err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "bondmux"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return "", "", "", err
	}
	sum := sha256.Sum256(spki)
	pin = base64.RawURLEncoding.EncodeToString(sum[:])

	certBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDer, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", "", err
	}
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer})
	return string(certBytes), string(keyBytes), pin, nil
}

func ClientTLSConfig(expectedPin string, insecureSkipPin bool) (*tls.Config, error) {
	expectedPin = strings.TrimSpace(expectedPin)
	if expectedPin == "" && !insecureSkipPin {
		return nil, errors.New("pin_sha256 is required (set insecure_skip_pin=true only for testing)")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if expectedPin == "" && insecureSkipPin {
				return nil
			}
			if len(rawCerts) == 0 {
				return errors.New("no server certificate presented")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			gotPin := base64.RawURLEncoding.EncodeToString(sum[:])
			if subtle.ConstantTimeCompare([]byte(gotPin), []byte(expectedPin)) != 1 {
				return fmt.Errorf("TLS pin mismatch: got %s", gotPin)
			}
			return nil
		},
	}, nil
}

func GenerateRandomToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func isIPv6Target(targetAddr string) bool {
	host, _, err := net.SplitHostPort(targetAddr)
	if err != nil {
		host = strings.Trim(targetAddr, "[]")
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() == nil
}

func localIPMatchesTarget(localIP, targetAddr string) bool {
	lip := net.ParseIP(strings.TrimSpace(localIP))
	if lip == nil {
		return false
	}
	host, _, err := net.SplitHostPort(targetAddr)
	if err != nil {
		host = strings.Trim(targetAddr, "[]")
	}
	tip := net.ParseIP(host)
	if tip == nil {

		return true
	}
	return (lip.To4() != nil) == (tip.To4() != nil)
}

func resolveInterfaceIP(ifaceName string, wantIPv6 bool) (string, error) {
	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return "", err
	}
	if ifi.Flags&net.FlagUp == 0 {
		return "", fmt.Errorf("interface %s is down", ifaceName)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if wantIPv6 {
			if ipn.IP.To4() != nil || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() || ipn.IP.IsUnspecified() {
				continue
			}
			return ipn.IP.String(), nil
		}
		ip4 := ipn.IP.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() {
			continue
		}
		return ip4.String(), nil
	}
	if wantIPv6 {
		return "", fmt.Errorf("interface %s has no active global IPv6 address", ifaceName)
	}
	return "", fmt.Errorf("interface %s has no active IPv4 address", ifaceName)
}

func findInterfaceByIP(ipStr string) (int, string, bool) {
	target := net.ParseIP(ipStr)
	if target == nil {
		return 0, "", false
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0, "", false
	}
	for _, ifi := range ifaces {
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.Equal(target) {
				return ifi.Index, ifi.Name, true
			}
		}
	}
	return 0, "", false
}

func resolveBindTarget(ifaceName, localIP string) (int, string, bool) {
	if ifaceName != "" {
		if ifi, err := net.InterfaceByName(ifaceName); err == nil {
			return ifi.Index, ifi.Name, true
		}
	}
	if localIP != "" {
		return findInterfaceByIP(localIP)
	}
	return 0, "", false
}

func Dial(ctx context.Context, opts DialOptions) (net.Conn, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}

	localBindIP := strings.TrimSpace(opts.LocalBindIP)
	ifaceName := strings.TrimSpace(opts.InterfaceName)

	if opts.SocksAddr == "" {
		wantV6 := isIPv6Target(opts.TargetAddr)
		if localBindIP != "" && !localIPMatchesTarget(localBindIP, opts.TargetAddr) {

			localBindIP = ""
		}
		if localBindIP == "" && ifaceName != "" {
			resolved, err := resolveInterfaceIP(ifaceName, wantV6)
			if err != nil {
				return nil, err
			}
			localBindIP = resolved
		}
		if localBindIP != "" {
			ip := net.ParseIP(localBindIP)
			if ip == nil {
				return nil, fmt.Errorf("invalid local_ip: %s", localBindIP)
			}
			dialer.LocalAddr = &net.TCPAddr{IP: ip}
		}
		if ifaceName != "" || localBindIP != "" {
			dialer.Control = makeBindControl(ifaceName, localBindIP)
		}

		c, err := dialer.DialContext(ctx, "tcp", opts.TargetAddr)
		if err != nil {
			return nil, err
		}
		tuneClientPipeSocket(c)
		return c, nil
	}

	c, err := dialer.DialContext(ctx, "tcp", opts.SocksAddr)
	if err != nil {
		return nil, err
	}
	tuneClientPipeSocket(c)
	_ = c.SetDeadline(time.Now().Add(timeout))
	defer c.SetDeadline(time.Time{})

	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		c.Close()
		return nil, err
	}
	var greetResp [2]byte
	if _, err := io.ReadFull(c, greetResp[:]); err != nil {
		c.Close()
		return nil, err
	}
	if greetResp[0] != 0x05 || greetResp[1] != 0x00 {
		c.Close()
		return nil, errors.New("socks5 auth negotiation failed")
	}

	host, portStr, err := net.SplitHostPort(opts.TargetAddr)
	if err != nil {
		c.Close()
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		c.Close()
		return nil, fmt.Errorf("invalid port: %s", portStr)
	}

	var req []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = make([]byte, 4+4+2)
			req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x01
			copy(req[4:8], ip4)
			binary.BigEndian.PutUint16(req[8:10], uint16(portNum))
		} else {
			ip6 := ip.To16()
			req = make([]byte, 4+16+2)
			req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x04
			copy(req[4:20], ip6)
			binary.BigEndian.PutUint16(req[20:22], uint16(portNum))
		}
	} else {
		if len(host) > 255 {
			c.Close()
			return nil, errors.New("hostname too long")
		}
		req = make([]byte, 4+1+len(host)+2)
		req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x03
		req[4] = uint8(len(host))
		copy(req[5:5+len(host)], []byte(host))
		binary.BigEndian.PutUint16(req[5+len(host):], uint16(portNum))
	}

	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(c, repHdr[:]); err != nil {
		c.Close()
		return nil, err
	}
	if repHdr[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("socks5 connect failed with code %d", repHdr[1])
	}

	var skip int
	switch repHdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(c, dlen[:]); err != nil {
			c.Close()
			return nil, err
		}
		skip = int(dlen[0]) + 2
	default:
		c.Close()
		return nil, errors.New("unknown socks5 atyp")
	}
	trash := make([]byte, skip)
	if _, err := io.ReadFull(c, trash); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func tuneClientPipeSocket(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(2 * 1024 * 1024)
		_ = tc.SetWriteBuffer(1 * 1024 * 1024)
	}
}
