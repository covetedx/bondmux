package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/covetedx/bondmux/internal/mux"
)

func ensureHostPort(rawHost, defaultPort string) (string, error) {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return "", errors.New("empty host")
	}
	if host, port, err := net.SplitHostPort(rawHost); err == nil {
		if host == "" {
			return "", errors.New("empty host")
		}
		if port == "" {
			port = defaultPort
		}
		return net.JoinHostPort(host, port), nil
	}
	cleanHost := strings.Trim(rawHost, "[]")
	return net.JoinHostPort(cleanHost, defaultPort), nil
}

func serveSocks5(listenAddr string, getSession func() *mux.Session) (net.Listener, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
				_ = tc.SetReadBuffer(4 * 1024 * 1024)
				_ = tc.SetWriteBuffer(4 * 1024 * 1024)
			}
			go handleSocks5Client(c, getSession())
		}
	}()
	return ln, nil
}

func handleSocks5Client(c net.Conn, sess *mux.Session) {
	if sess == nil {
		c.Close()
		return
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		c.Close()
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		c.Close()
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		c.Close()
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		c.Close()
		return
	}
	if req[1] != 0x01 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		c.Close()
		return
	}

	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			c.Close()
			return
		}
		host = net.IP(ip[:]).String()
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			c.Close()
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(c, dlen[:]); err != nil {
			c.Close()
			return
		}
		dbuf := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(c, dbuf); err != nil {
			c.Close()
			return
		}
		host = string(dbuf)
	default:
		c.Close()
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		c.Close()
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	_ = c.SetDeadline(time.Time{})

	err := sess.OpenClientStreamWithHook(c, target, func() error {
		_, werr := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return werr
	})
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		c.Close()
	}
}

func serveHTTPProxy(listenAddr string, getSession func() *mux.Session) (net.Listener, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
				_ = tc.SetReadBuffer(4 * 1024 * 1024)
				_ = tc.SetWriteBuffer(4 * 1024 * 1024)
			}
			go handleHTTPProxyClient(c, getSession())
		}
	}()
	return ln, nil
}

type multiReadConn struct {
	net.Conn
	r io.Reader
}

func (m *multiReadConn) Read(p []byte) (int, error) {
	return m.r.Read(p)
}

func (m *multiReadConn) CloseWrite() error {
	if cw, ok := m.Conn.(mux.CloseWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func handleHTTPProxyClient(c net.Conn, sess *mux.Session) {
	if sess == nil {
		_, _ = c.Write([]byte("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 27\r\n\r\nBondMux is not connected."))
		c.Close()
		return
	}
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	req, err := http.ReadRequest(br)
	if err != nil {
		c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	if strings.EqualFold(req.Method, http.MethodConnect) {
		rawConnectHost := req.Host
		if rawConnectHost == "" {
			rawConnectHost = req.URL.Host
		}
		target, err := ensureHostPort(rawConnectHost, "443")
		if err != nil {
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
			return
		}
		mc := &multiReadConn{Conn: c, r: br}
		err = sess.OpenClientStreamWithHook(mc, target, func() error {
			_, werr := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			return werr
		})
		if err != nil {
			_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			c.Close()
		}
		return
	}

	rawHost := req.Host
	if rawHost == "" {
		rawHost = req.URL.Host
	}
	target, err := ensureHostPort(rawHost, "80")
	if err != nil {
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		c.Close()
		return
	}

	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Set("Connection", "close")
	req.Close = true

	var firstReqBuf bytes.Buffer
	if err := req.Write(&firstReqBuf); err != nil {
		c.Close()
		return
	}
	mc := &multiReadConn{Conn: c, r: io.MultiReader(&firstReqBuf, br)}
	if err := sess.OpenClientStreamWithHook(mc, target, nil); err != nil {
		_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		c.Close()
	}
}
