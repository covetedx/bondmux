package proto

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestFrameRoundTripAndMaxLimit(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte("hello-bondmux-frame")
	if err := WriteFrame(&buf, FrameData, 42, payload); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}

	fType, sid, body, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}
	if fType != FrameData || sid != 42 || !bytes.Equal(body, payload) {
		t.Fatalf("unexpected frame: type=%d sid=%d body=%q", fType, sid, body)
	}

	oversized := make([]byte, MaxFrameBody+1)
	if err := WriteFrame(&buf, FrameData, 1, oversized); err == nil {
		t.Fatalf("expected error for oversized WriteFrame")
	}

	var badHdr [9]byte
	badHdr[0] = FrameData
	binary.BigEndian.PutUint32(badHdr[5:9], uint32(MaxFrameBody+10))
	if _, _, _, err := ReadFrame(bytes.NewReader(badHdr[:])); err == nil {
		t.Fatalf("expected error for oversized ReadFrame header")
	}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcpPair listen: %v", err)
	}
	defer ln.Close()
	srvCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		srvCh <- c
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("tcpPair dial: %v", err)
	}
	c2 := <-srvCh
	if c2 == nil {
		c1.Close()
		t.Fatalf("tcpPair accept failed")
	}
	return c1, c2
}

func TestHandshakeAuth(t *testing.T) {
	c1, c2 := tcpPair(t)
	defer c1.Close()
	defer c2.Close()

	wantSID := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	errCh := make(chan error, 1)
	go func() {
		errCh <- ClientHandshake(c1, "secret-token-123", wantSID, "Wi-Fi", "Wi-Fi#1")
	}()

	gotSID, gotLeg, gotLabel, err := ServerHandshake(c2, "secret-token-123")
	if err != nil {
		t.Fatalf("ServerHandshake failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("ClientHandshake failed: %v", err)
	}
	if gotSID != wantSID || gotLeg != "Wi-Fi" || gotLabel != "Wi-Fi#1" {
		t.Fatalf("handshake mismatch: sid=%x leg=%q label=%q", gotSID, gotLeg, gotLabel)
	}

	b1, b2 := tcpPair(t)
	defer b1.Close()
	defer b2.Close()
	go func() {
		errCh <- ClientHandshake(b1, "wrong-token", wantSID, "USB", "USB#1")
	}()
	if _, _, _, err := ServerHandshake(b2, "secret-token-123"); err == nil {
		t.Fatalf("expected ServerHandshake to reject invalid token")
	}
	if err := <-errCh; err == nil {
		t.Fatalf("expected ClientHandshake to receive rejection")
	}
}

func TestClientTLSConfigPinPolicy(t *testing.T) {
	if _, err := ClientTLSConfig("", false); err == nil {
		t.Fatalf("expected error when pin is empty and insecureSkipPin is false")
	}
	if _, err := ClientTLSConfig("", true); err != nil {
		t.Fatalf("expected empty pin to succeed when insecureSkipPin is true: %v", err)
	}

	certPEM, keyPEM, pin, err := GenerateSelfSignedTLS()
	if err != nil {
		t.Fatalf("GenerateSelfSignedTLS failed: %v", err)
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("X509KeyPair failed: %v", err)
	}
	srvTLS := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("tls.Listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	goodCfg, err := ClientTLSConfig(pin, false)
	if err != nil {
		t.Fatalf("ClientTLSConfig(good) failed: %v", err)
	}
	conn, err := tls.Dial("tcp", ln.Addr().String(), goodCfg)
	if err != nil {
		t.Fatalf("tls.Dial with valid pin failed: %v", err)
	}
	conn.Close()

	badCfg, err := ClientTLSConfig("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", false)
	if err != nil {
		t.Fatalf("ClientTLSConfig(bad) failed: %v", err)
	}
	if c, err := tls.Dial("tcp", ln.Addr().String(), badCfg); err == nil {
		c.Close()
		t.Fatalf("expected tls.Dial with wrong pin to fail")
	}
}

func TestDialDirectAndSocks5(t *testing.T) {

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("target listen: %v", err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dc, err := Dial(ctx, DialOptions{TargetAddr: targetLn.Addr().String(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("direct Dial failed: %v", err)
	}
	_, _ = dc.Write([]byte("ping"))
	var reply [4]byte
	if _, err := io.ReadFull(dc, reply[:]); err != nil || string(reply[:]) != "ping" {
		t.Fatalf("direct echo mismatch: %q err=%v", reply[:], err)
	}
	dc.Close()

	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks listen: %v", err)
	}
	defer socksLn.Close()
	go func() {
		c, err := socksLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var greet [3]byte
		if _, err := io.ReadFull(c, greet[:]); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x05, 0x00})
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		var ip [4]byte
		var port [2]byte
		_, _ = io.ReadFull(c, ip[:])
		_, _ = io.ReadFull(c, port[:])
		dst := net.JoinHostPort(net.IP(ip[:]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(port[:]))))
		up, err := net.Dial("tcp", dst)
		if err != nil {
			return
		}
		defer up.Close()
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		go io.Copy(up, c)
		_, _ = io.Copy(c, up)
	}()

	sc, err := Dial(ctx, DialOptions{
		SocksAddr:  socksLn.Addr().String(),
		TargetAddr: targetLn.Addr().String(),
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("SOCKS5 Dial failed: %v", err)
	}
	defer sc.Close()
	_, _ = sc.Write([]byte("pong"))
	if _, err := io.ReadFull(sc, reply[:]); err != nil || string(reply[:]) != "pong" {
		t.Fatalf("socks5 echo mismatch: %q err=%v", reply[:], err)
	}
}

func TestIsIPv6TargetAndFamilyMatch(t *testing.T) {
	if !isIPv6Target("[2001:db8::1]:10550") {
		t.Fatalf("expected [2001:db8::1]:10550 to be detected as IPv6 target")
	}
	if isIPv6Target("203.0.113.10:10550") || isIPv6Target("bond.example.com:10550") {
		t.Fatalf("expected IPv4/hostname not to be detected as IPv6 literal")
	}
	if !localIPMatchesTarget("192.168.1.5", "203.0.113.10:10550") {
		t.Fatalf("expected IPv4 local IP to match IPv4 target")
	}
	if localIPMatchesTarget("192.168.1.5", "[2001:db8::1]:10550") {
		t.Fatalf("expected IPv4 local IP NOT to match IPv6 target")
	}
	if !localIPMatchesTarget("2001:db8::2", "[2001:db8::1]:10550") {
		t.Fatalf("expected IPv6 local IP to match IPv6 target")
	}
}
