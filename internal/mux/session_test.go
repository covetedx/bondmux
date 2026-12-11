package mux

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/covetedx/bondmux/internal/proto"
)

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
		t.Fatalf("tcpPair accept nil")
	}
	return c1, c2
}

func startEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func TestMultiPipeTransferAndReordering(t *testing.T) {
	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	var sid [16]byte
	clientSess := NewSession(sid, true, nil)
	defer clientSess.Close()
	serverSess := NewSession(sid, false, func(target string) (net.Conn, error) {
		return net.Dial("tcp", target)
	})
	defer serverSess.Close()

	for _, leg := range []string{"Wi-Fi", "USB"} {
		for i := 0; i < 2; i++ {
			c1, c2 := tcpPair(t)
			clientSess.AddPipe(c1, leg, leg)
			serverSess.AddPipe(c2, leg, leg)
		}
	}

	appC, appS := tcpPair(t)
	defer appC.Close()
	if err := clientSess.OpenClientStream(appS, echoAddr); err != nil {
		t.Fatalf("OpenClientStream: %v", err)
	}

	payload := make([]byte, 2*1024*1024)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = appC.Write(payload)
		if tc, ok := appC.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	got, err := io.ReadAll(appC)
	wg.Wait()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("payload integrity mismatch: got %d bytes, want %d", len(got), len(payload))
	}

	stats := clientSess.SnapshotStats()
	if len(stats) != 2 || stats[0].LegName != "USB" || stats[1].LegName != "Wi-Fi" {
		t.Fatalf("expected deterministic sorted 2 legs, got %+v", stats)
	}
	for _, st := range stats {
		if st.TxBytes == 0 || st.RxBytes == 0 {
			t.Errorf("expected leg %s to carry both TX and RX traffic: %+v", st.LegName, st)
		}
	}
}

func TestHalfCloseNoStreamLeak(t *testing.T) {
	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	var sid [16]byte
	clientSess := NewSession(sid, true, nil)
	defer clientSess.Close()
	serverSess := NewSession(sid, false, func(target string) (net.Conn, error) {
		return net.Dial("tcp", target)
	})
	defer serverSess.Close()

	c1, c2 := tcpPair(t)
	clientSess.AddPipe(c1, "Leg1", "Leg1#1")
	serverSess.AddPipe(c2, "Leg1", "Leg1#1")

	for i := 0; i < 10; i++ {
		appC, appS := tcpPair(t)
		if err := clientSess.OpenClientStream(appS, echoAddr); err != nil {
			t.Fatalf("stream %d open: %v", i, err)
		}
		msg := []byte("clean-half-close-check")
		_, _ = appC.Write(msg)
		_ = appC.(*net.TCPConn).CloseWrite()
		got, err := io.ReadAll(appC)
		appC.Close()
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("stream %d echo failed: got=%q err=%v", i, got, err)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if clientSess.ActiveStreamCount() == 0 && serverSess.ActiveStreamCount() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("stream leak detected: client=%d server=%d",
		clientSess.ActiveStreamCount(), serverSess.ActiveStreamCount())
}

func TestMidStreamPipeFailover(t *testing.T) {
	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	var sid [16]byte
	clientSess := NewSession(sid, true, nil)
	defer clientSess.Close()
	serverSess := NewSession(sid, false, func(target string) (net.Conn, error) {
		return net.Dial("tcp", target)
	})
	defer serverSess.Close()

	c1, c2 := tcpPair(t)
	c3, c4 := tcpPair(t)
	p1 := clientSess.AddPipe(c1, "Leg1", "Leg1#1")
	serverSess.AddPipe(c2, "Leg1", "Leg1#1")
	clientSess.AddPipe(c3, "Leg2", "Leg2#1")
	serverSess.AddPipe(c4, "Leg2", "Leg2#1")

	appC, appS := tcpPair(t)
	defer appC.Close()
	if err := clientSess.OpenClientStream(appS, echoAddr); err != nil {
		t.Fatalf("OpenClientStream: %v", err)
	}

	payload := make([]byte, 4*1024*1024)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	go func() {

		_, _ = appC.Write(payload[:len(payload)/2])
		p1.Close()
		_, _ = appC.Write(payload[len(payload)/2:])
		_ = appC.(*net.TCPConn).CloseWrite()
	}()

	got, err := io.ReadAll(appC)
	if err != nil {
		t.Fatalf("ReadAll after failover: %v", err)
	}
	if len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("failover integrity mismatch: got %d bytes, want %d", len(got), len(payload))
	}
}

type stallConn struct {
	net.Conn
	mu       sync.Mutex
	deadline time.Time
	closed   chan struct{}
	once     sync.Once
}

func newStallConn(inner net.Conn) *stallConn {
	return &stallConn{Conn: inner, closed: make(chan struct{})}
}

func (s *stallConn) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.deadline = t
	s.mu.Unlock()
	return nil
}

func (s *stallConn) Read(p []byte) (int, error) {
	s.mu.Lock()
	dl := s.deadline
	s.mu.Unlock()
	if dl.IsZero() {
		<-s.closed
		return 0, net.ErrClosed
	}
	wait := time.Until(dl)
	if wait <= 0 {
		return 0, &net.OpError{Op: "read", Err: timeoutErr{}}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-s.closed:
		return 0, net.ErrClosed
	case <-timer.C:
		return 0, &net.OpError{Op: "read", Err: timeoutErr{}}
	}
}

func (s *stallConn) Write(p []byte) (int, error) {
	select {
	case <-s.closed:
		return 0, net.ErrClosed
	default:
		return len(p), nil
	}
}

func (s *stallConn) Close() error {
	s.once.Do(func() { close(s.closed) })
	return s.Conn.Close()
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestZombiePipeReadTimeoutFailover(t *testing.T) {
	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	cfg := SessionConfig{
		PingInterval: 50 * time.Millisecond,
		ReadTimeout:  200 * time.Millisecond,
	}
	var sid [16]byte
	clientSess := NewSessionWithConfig(sid, true, nil, cfg)
	defer clientSess.Close()
	serverSess := NewSessionWithConfig(sid, false, func(target string) (net.Conn, error) {
		return net.Dial("tcp", target)
	}, cfg)
	defer serverSess.Close()

	c1, c2 := tcpPair(t)
	clientSess.AddPipe(c1, "Healthy", "Healthy#1")
	serverSess.AddPipe(c2, "Healthy", "Healthy#1")

	z1, z2 := tcpPair(t)
	defer z2.Close()
	zombiePipe := clientSess.AddPipe(newStallConn(z1), "Zombie", "Zombie#1")

	appC, appS := tcpPair(t)
	defer appC.Close()
	if err := clientSess.OpenClientStream(appS, echoAddr); err != nil {
		t.Fatalf("OpenClientStream: %v", err)
	}

	payload := make([]byte, 512*1024)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	go func() {
		_, _ = appC.Write(payload)
		_ = appC.(*net.TCPConn).CloseWrite()
	}()

	got, err := io.ReadAll(appC)
	if err != nil {
		t.Fatalf("ReadAll with zombie pipe: %v", err)
	}
	if len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("zombie failover integrity mismatch: got %d, want %d", len(got), len(payload))
	}

	select {
	case <-zombiePipe.closeCh:
	case <-time.After(1 * time.Second):
		t.Fatalf("expected zombie pipe to close automatically after ReadTimeout")
	}
}

func TestDispatchChunkRaceWithPipeClose(t *testing.T) {
	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	var sid [16]byte
	clientSess := NewSession(sid, true, nil)
	defer clientSess.Close()
	serverSess := NewSession(sid, false, func(target string) (net.Conn, error) {
		return net.Dial("tcp", target)
	})
	defer serverSess.Close()

	a1, a2 := tcpPair(t)
	clientSess.AddPipe(a1, "Anchor", "Anchor#1")
	serverSess.AddPipe(a2, "Anchor", "Anchor#1")

	var killList []*Pipe
	for i := 0; i < 8; i++ {
		c1, c2 := tcpPair(t)
		p := clientSess.AddPipe(c1, "Churn", "Churn")
		serverSess.AddPipe(c2, "Churn", "Churn")
		killList = append(killList, p)
	}

	appC, appS := tcpPair(t)
	defer appC.Close()
	if err := clientSess.OpenClientStream(appS, echoAddr); err != nil {
		t.Fatalf("OpenClientStream: %v", err)
	}

	payload := make([]byte, 3*1024*1024)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	go func() {
		for _, p := range killList {
			time.Sleep(2 * time.Millisecond)
			p.Close()
		}
	}()

	go func() {
		_, _ = appC.Write(payload)
		_ = appC.(*net.TCPConn).CloseWrite()
	}()

	got, err := io.ReadAll(appC)
	if err != nil {
		t.Fatalf("ReadAll during rapid pipe churn: %v", err)
	}
	if len(got) != len(payload) || sha256.Sum256(got) != wantHash {
		t.Fatalf("chunk lost during pipe close race: got %d bytes, want %d", len(got), len(payload))
	}
}

func TestHalfClosePreservesTrailingChunkForFailover(t *testing.T) {

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	wantResp := bytes.Repeat([]byte("TRAILING-CHUNK-DATA!"), 8*1024)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.ReadAll(c)
		_, _ = c.Write(wantResp)
	}()

	var sid [16]byte
	cfg := SessionConfig{PingInterval: 50 * time.Millisecond, ReadTimeout: 250 * time.Millisecond}
	clientSess := NewSessionWithConfig(sid, true, nil, cfg)
	defer clientSess.Close()
	serverSess := NewSessionWithConfig(sid, false, func(target string) (net.Conn, error) {
		return net.Dial("tcp", target)
	}, cfg)
	defer serverSess.Close()

	c1, c2 := tcpPair(t)
	clientSess.AddPipe(c1, "Healthy", "Healthy#1")
	serverSess.AddPipe(c2, "Healthy", "Healthy#1")

	z1, z2 := tcpPair(t)
	defer z1.Close()
	serverSess.AddPipe(newStallConn(z2), "ServerZombie", "ServerZombie#1")

	appC, appS := tcpPair(t)
	defer appC.Close()
	if err := clientSess.OpenClientStream(appS, ln.Addr().String()); err != nil {
		t.Fatalf("OpenClientStream: %v", err)
	}

	_, _ = appC.Write([]byte("GET /trailing"))
	_ = appC.(*net.TCPConn).CloseWrite()

	got, err := io.ReadAll(appC)
	if err != nil {
		t.Fatalf("ReadAll trailing chunks: %v", err)
	}
	if !bytes.Equal(got, wantResp) {
		t.Fatalf("trailing chunk truncated on half-close failover: got %d bytes, want %d", len(got), len(wantResp))
	}

	dl := time.Now().Add(2 * time.Second)
	for time.Now().Before(dl) {
		if clientSess.ActiveStreamCount() == 0 && serverSess.ActiveStreamCount() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("stream did not clean up after trailing ACKs: client=%d server=%d",
		clientSess.ActiveStreamCount(), serverSess.ActiveStreamCount())
}

func TestOpenTimeoutExceedsReadTimeout(t *testing.T) {
	if DefaultOpenTimeout <= DefaultReadTimeout {
		t.Fatalf("DefaultOpenTimeout (%v) must exceed DefaultReadTimeout (%v) so zombie pipe failover can rescue FrameOpen",
			DefaultOpenTimeout, DefaultReadTimeout)
	}
}

func TestSendCtrlAnyRetriesWhenPipeClosing(t *testing.T) {
	var sid [16]byte
	s := NewSession(sid, true, nil)
	defer s.Close()

	c1, c2 := tcpPair(t)
	defer c2.Close()
	p1 := s.AddPipe(c1, "Dead", "Dead#1")

	c3, c4 := tcpPair(t)
	defer c4.Close()
	p2 := s.AddPipe(c3, "Alive", "Alive#1")
	p1.srttNs.Store(int64(1 * time.Millisecond))
	p2.srttNs.Store(int64(50 * time.Millisecond))

	p1.Close()
	if ok := p1.enqueueCtrl(outFrame{fType: proto.FrameFin, streamID: 7, body: make([]byte, 8)}); ok {
		t.Fatalf("expected enqueueCtrl on closed pipe to return false")
	}

	if err := s.sendCtrlAny(outFrame{fType: proto.FrameFin, streamID: 7, body: make([]byte, 8)}); err != nil {
		t.Fatalf("sendCtrlAny failed: %v", err)
	}
	_ = c4.SetReadDeadline(time.Now().Add(1 * time.Second))
	fType, gotSID, _, err := proto.ReadFrame(c4)
	if err != nil || fType != proto.FrameFin || gotSID != 7 {
		t.Fatalf("expected FrameFin rescued onto surviving pipe p2, got type=%d sid=%d err=%v", fType, gotSID, err)
	}
}

func TestOpenClientStreamWithHookLeavesConnOpenOnError(t *testing.T) {
	var sid [16]byte
	clientSess := NewSession(sid, true, nil)
	defer clientSess.Close()
	serverSess := NewSession(sid, false, func(target string) (net.Conn, error) {
		return nil, errors.New("connection refused by target")
	})
	defer serverSess.Close()

	c1, c2 := tcpPair(t)
	clientSess.AddPipe(c1, "Leg1", "Leg1#1")
	serverSess.AddPipe(c2, "Leg1", "Leg1#1")

	appC, appS := tcpPair(t)
	defer appC.Close()
	defer appS.Close()

	err := clientSess.OpenClientStreamWithHook(appS, "198.51.100.1:443", nil)
	if err == nil {
		t.Fatalf("expected OpenClientStreamWithHook to return remote dial error")
	}
	if _, werr := appS.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n")); werr != nil {
		t.Fatalf("expected caller to be able to write error response before closing localConn: %v", werr)
	}
}
