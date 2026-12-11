package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/covetedx/bondmux/internal/config"
	"github.com/covetedx/bondmux/internal/mux"
	"github.com/covetedx/bondmux/internal/proto"
)

func TestEnsureHostPortIPv6(t *testing.T) {
	cases := []struct {
		in      string
		defPort string
		want    string
	}{
		{"example.com", "443", "example.com:443"},
		{"example.com:8443", "443", "example.com:8443"},
		{"[2001:db8::1]:443", "443", "[2001:db8::1]:443"},
		{"[2001:db8::1]", "443", "[2001:db8::1]:443"},
		{"2001:db8::1", "80", "[2001:db8::1]:80"},
		{"127.0.0.1", "80", "127.0.0.1:80"},
		{"example.com:", "443", "example.com:443"},
		{"[2001:db8::1]:", "443", "[2001:db8::1]:443"},
	}
	for _, tc := range cases {
		got, err := ensureHostPort(tc.in, tc.defPort)
		if err != nil {
			t.Errorf("ensureHostPort(%q, %q) unexpected error: %v", tc.in, tc.defPort, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ensureHostPort(%q, %q) = %q, want %q", tc.in, tc.defPort, got, tc.want)
		}
	}
}

func startInProcessBondServer(t *testing.T) (addr, token, pin string, cleanup func()) {
	t.Helper()
	certPEM, keyPEM, pin, err := proto.GenerateSelfSignedTLS()
	if err != nil {
		t.Fatalf("GenerateSelfSignedTLS: %v", err)
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	token = "e2e-test-token"
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bond server listen: %v", err)
	}

	var sessMu sync.Mutex
	sessions := make(map[[16]byte]*mux.Session)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				tc := tls.Server(c, tlsCfg)
				if err := tc.Handshake(); err != nil {
					_ = tc.Close()
					return
				}
				sid, leg, label, err := proto.ServerHandshake(tc, token)
				if err != nil {
					_ = tc.Close()
					return
				}
				sessMu.Lock()
				sess := sessions[sid]
				if sess == nil {
					sess = mux.NewSession(sid, false, func(target string) (net.Conn, error) {
						return net.Dial("tcp", target)
					})
					sessions[sid] = sess
				}
				sessMu.Unlock()
				sess.AddPipe(tc, leg, label)
			}(raw)
		}
	}()

	return ln.Addr().String(), token, pin, func() {
		ln.Close()
		sessMu.Lock()
		for _, s := range sessions {
			s.Close()
		}
		sessMu.Unlock()
	}
}

func TestClientServerE2EProxies(t *testing.T) {
	srvAddr, token, pin, stopSrv := startInProcessBondServer(t)
	defer stopSrv()

	var gotConnHdr string
	targetHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotConnHdr = r.Header.Get("Connection")
		_, _ = w.Write([]byte("hello-through-bondmux"))
	}))
	defer targetHTTP.Close()

	mgr := NewClientManager("", nil)
	defer mgr.Shutdown()

	cfg := &config.ClientConfig{
		Server:       srvAddr,
		Token:        token,
		PinSHA256:    pin,
		Socks5Listen: "127.0.0.1:0",
		HttpListen:   "127.0.0.1:0",
		StatsListen:  "127.0.0.1:0",
		Legs: []config.LegConfig{
			{Name: "LoopA", Pipes: 2},
			{Name: "LoopB", Pipes: 2},
		},
	}
	if err := mgr.Connect(cfg); err != nil {
		t.Fatalf("mgr.Connect: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.Status().TotalPipes >= 4 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if mgr.Status().TotalPipes < 2 {
		t.Fatalf("expected bonded pipes online, got %+v", mgr.Status())
	}

	socksLn, err := serveSocks5("127.0.0.1:0", mgr.Session)
	if err != nil {
		t.Fatalf("serveSocks5: %v", err)
	}
	defer socksLn.Close()
	httpLn, err := serveHTTPProxy("127.0.0.1:0", mgr.Session)
	if err != nil {
		t.Fatalf("serveHTTPProxy: %v", err)
	}
	defer httpLn.Close()

	proxyURL, _ := url.Parse("http://" + httpLn.Addr().String())
	httpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	resp, err := httpClient.Get(targetHTTP.URL)
	if err != nil {
		t.Fatalf("HTTP proxy GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello-through-bondmux" {
		t.Fatalf("HTTP proxy body = %q", body)
	}
	if !strings.EqualFold(gotConnHdr, "close") {
		t.Fatalf("expected plain HTTP proxy to forward Connection: close, got %q", gotConnHdr)
	}

	targetAddr := strings.TrimPrefix(targetHTTP.URL, "http://")
	conn, err := net.DialTimeout("tcp", httpLn.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial HTTP proxy: %v", err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("CONNECT status failed: %q err=%v", statusLine, err)
	}
	_, _ = br.ReadString('\n')
	_, _ = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetAddr)
	rawResp, _ := io.ReadAll(br)
	if !strings.Contains(string(rawResp), "hello-through-bondmux") {
		t.Fatalf("CONNECT response body missing payload: %q", string(rawResp))
	}

	sc, err := proto.Dial(context.Background(), proto.DialOptions{
		SocksAddr:  socksLn.Addr().String(),
		TargetAddr: targetAddr,
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatalf("SOCKS5 dial through proxy failed: %v", err)
	}
	defer sc.Close()
	_, _ = fmt.Fprintf(sc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetAddr)
	socksResp, _ := io.ReadAll(sc)
	if !strings.Contains(string(socksResp), "hello-through-bondmux") {
		t.Fatalf("SOCKS5 response body missing payload: %q", string(socksResp))
	}
}

func TestProxyReturns502AndSocksErrorOnRemoteDialFailure(t *testing.T) {
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe listen: %v", err)
	}
	closedTarget := probeLn.Addr().String()
	probeLn.Close()

	srvAddr, token, pin, stopSrv := startInProcessBondServer(t)
	defer stopSrv()

	mgr := NewClientManager("", nil)
	defer mgr.Shutdown()
	if err := mgr.Connect(&config.ClientConfig{
		Server:    srvAddr,
		Token:     token,
		PinSHA256: pin,
		Legs:      []config.LegConfig{{Name: "Loop", Pipes: 1}},
	}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && mgr.Status().TotalPipes < 1 {
		time.Sleep(20 * time.Millisecond)
	}

	httpLn, err := serveHTTPProxy("127.0.0.1:0", mgr.Session)
	if err != nil {
		t.Fatalf("serveHTTPProxy: %v", err)
	}
	defer httpLn.Close()

	hc, err := net.DialTimeout("tcp", httpLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial http proxy: %v", err)
	}
	defer hc.Close()
	_, _ = fmt.Fprintf(hc, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", closedTarget, closedTarget)
	rawHTTP, _ := io.ReadAll(hc)
	if !strings.Contains(string(rawHTTP), "502 Bad Gateway") {
		t.Fatalf("expected HTTP 502 Bad Gateway response, got %q", string(rawHTTP))
	}

	socksLn, err := serveSocks5("127.0.0.1:0", mgr.Session)
	if err != nil {
		t.Fatalf("serveSocks5: %v", err)
	}
	defer socksLn.Close()

	_, serr := proto.Dial(context.Background(), proto.DialOptions{
		SocksAddr:  socksLn.Addr().String(),
		TargetAddr: closedTarget,
		Timeout:    2 * time.Second,
	})
	if serr == nil || !strings.Contains(serr.Error(), "socks5 connect failed with code 4") {
		t.Fatalf("expected SOCKS5 error code 4, got %v", serr)
	}
}
