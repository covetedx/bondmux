package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/covetedx/bondmux/internal/config"
	"github.com/covetedx/bondmux/internal/mux"
	"github.com/covetedx/bondmux/internal/proto"
)

var Version = "1.0.0"

const tlsHandshakeTimeout = 10 * time.Second

var privateCIDRs []*net.IPNet

func init() {
	for _, cidr := range []string{
		"0.0.0.0/8",
		"127.0.0.0/8",
		"10.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"100.64.0.0/10",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"::1/128",
		"64:ff9b::/96",
		"100::/64",
		"2002::/16",
		"fe80::/10",
		"fc00::/7",
		"ff00::/8",
	} {
		if _, ipnet, err := net.ParseCIDR(cidr); err == nil {
			privateCIDRs = append(privateCIDRs, ipnet)
		}
	}
}

func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, n := range privateCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func safeDialPublic(allowLocal bool) mux.OpenDialFunc {
	return func(targetAddr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(targetAddr)
		if err != nil {
			return nil, err
		}
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("dns lookup failed for %s: %v", host, err)
		}
		var chosen net.IP
		for _, ip := range ips {
			if !allowLocal && isPrivateIP(ip) {
				return nil, errors.New("access to private/internal address blocked")
			}
			if ip4 := ip.To4(); ip4 != nil {
				chosen = ip4
				break
			}
			if chosen == nil {
				chosen = ip
			}
		}
		d := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 20 * time.Second}
		return d.Dial("tcp", net.JoinHostPort(chosen.String(), port))
	}
}

func loadOrInitServerConfig(path, listenFlag, statusFlag string) (*config.ServerConfig, error) {
	if data, err := os.ReadFile(path); err == nil {
		var cfg config.ServerConfig
		if err := json.Unmarshal(data, &cfg); err != nil {
			return nil, err
		}
		if listenFlag != "" {
			cfg.Listen = listenFlag
		}
		if statusFlag != "" {
			cfg.StatusAddr = statusFlag
		}
		if cfg.Listen == "" {
			cfg.Listen = config.DefaultServerListen
		}
		return &cfg, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	tok := strings.TrimSpace(os.Getenv("BONDMUX_TOKEN"))
	if tok == "" {
		var err error
		tok, err = proto.GenerateRandomToken(24)
		if err != nil {
			return nil, err
		}
	}
	certPEM, keyPEM, pin, err := proto.GenerateSelfSignedTLS()
	if err != nil {
		return nil, err
	}

	listen := listenFlag
	if listen == "" {
		listen = config.DefaultServerListen
	}
	statusAddr := statusFlag
	if statusAddr == "" {
		statusAddr = config.DefaultStatusListen
	}
	cfg := &config.ServerConfig{
		Listen:     listen,
		StatusAddr: statusAddr,
		Token:      tok,
		CertPEM:    certPEM,
		KeyPEM:     keyPEM,
		PinSHA256:  pin,
	}

	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	return cfg, nil
}

func buildPublicURI(cfg *config.ServerConfig, publicHost string) string {
	host, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil || port == "" {
		port = "10550"
	}
	chosen := strings.TrimSpace(publicHost)
	if chosen == "" {
		if host == "" || host == "0.0.0.0" || host == "::" {
			return fmt.Sprintf("bondmux://%s@<YOUR_SERVER_IP>:%s?pin=%s",
				url.User(cfg.Token).String(), port, url.QueryEscape(cfg.PinSHA256))
		}
		chosen = host
	}

	if _, _, err := net.SplitHostPort(chosen); err == nil {
		return config.FormatURI(chosen, cfg.Token, cfg.PinSHA256)
	}
	return config.FormatURI(net.JoinHostPort(strings.Trim(chosen, "[]"), port), cfg.Token, cfg.PinSHA256)
}

func acceptTLSWithTimeout(rawConn net.Conn, tlsCfg *tls.Config, timeout time.Duration) (*tls.Conn, error) {
	tlsConn := tls.Server(rawConn, tlsCfg)
	_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	_ = tlsConn.SetDeadline(time.Time{})
	return tlsConn, nil
}

func main() {
	cfgPath := flag.String("config", "server.json", "Path to server.json")
	listenFlag := flag.String("listen", "", "Override listen address (e.g. 0.0.0.0:10550)")
	statusFlag := flag.String("status", "", "Override status HTTP listen address (e.g. 127.0.0.1:10551)")
	publicHost := flag.String("public-host", "", "Public IP or domain for -print-uri output")
	printURI := flag.Bool("print-uri", false, "Initialize/load config, print bondmux:// URI, and exit")
	allowLocal := flag.Bool("allow-local-test", false, "Allow dialing private/loopback targets (testing only)")
	showVer := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVer {
		fmt.Printf("bondmux-server %s\n", Version)
		return
	}

	cfg, err := loadOrInitServerConfig(*cfgPath, *listenFlag, *statusFlag)
	if err != nil {
		log.Fatalf("Config error: %v", err)
	}

	if *printURI {
		fmt.Println(buildPublicURI(cfg, *publicHost))
		return
	}

	cert, err := tls.X509KeyPair([]byte(cfg.CertPEM), []byte(cfg.KeyPEM))
	if err != nil {
		log.Fatalf("TLS keypair error: %v", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatalf("Listen error on %s: %v", cfg.Listen, err)
	}

	var sessMu sync.Mutex
	sessions := make(map[[16]byte]*mux.Session)
	dialFn := safeDialPublic(*allowLocal)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				sessMu.Lock()
				for id, s := range sessions {
					if s.ActivePipeCount() == 0 && time.Since(s.LastActive()) > 3*time.Minute {
						for _, st := range s.SnapshotStats() {
							log.Printf("Session %x summary [%s]: TX=%.2f MB RX=%.2f MB",
								id[:4], st.LegName, float64(st.TxBytes)/(1024*1024), float64(st.RxBytes)/(1024*1024))
						}
						s.Close()
						delete(sessions, id)
					}
				}
				sessMu.Unlock()
			}
		}
	}()

	var statusSrv *http.Server
	if cfg.StatusAddr != "" {
		muxHTTP := http.NewServeMux()
		muxHTTP.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
			sessMu.Lock()
			out := make([]map[string]any, 0, len(sessions))
			for id, s := range sessions {
				out = append(out, map[string]any{
					"session": fmt.Sprintf("%x", id[:4]),
					"pipes":   s.ActivePipeCount(),
					"streams": s.ActiveStreamCount(),
					"legs":    s.SnapshotStats(),
				})
			}
			sessMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
		})
		statusSrv = &http.Server{
			Addr:              cfg.StatusAddr,
			Handler:           muxHTTP,
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if err := statusSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("Status server error: %v", err)
			}
		}()
	}

	log.Printf("BondMux Server %s listening on %s (Pin: %s)", Version, cfg.Listen, cfg.PinSHA256)
	log.Printf("Run with -print-uri [-public-host YOUR_IP] to print the client connection link.")

	go func() {
		<-ctx.Done()
		log.Printf("Shutting down BondMux Server...")
		_ = ln.Close()
		if statusSrv != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = statusSrv.Shutdown(shutCtx)
			cancel()
		}
		sessMu.Lock()
		for id, s := range sessions {
			s.Close()
			delete(sessions, id)
		}
		sessMu.Unlock()
	}()

	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if tc, ok := rawConn.(*net.TCPConn); ok {
			proto.TuneServerPipeSocket(tc)
		}

		go func(c net.Conn) {
			tlsConn, err := acceptTLSWithTimeout(c, tlsCfg, tlsHandshakeTimeout)
			if err != nil {
				return
			}
			sid, legName, label, err := proto.ServerHandshake(tlsConn, cfg.Token)
			if err != nil {
				_ = tlsConn.Close()
				return
			}

			sessMu.Lock()
			sess := sessions[sid]
			if sess == nil {
				sess = mux.NewSession(sid, false, dialFn)
				sessions[sid] = sess
				log.Printf("New client session %x started", sid[:4])
			}

			sess.AddPipe(tlsConn, legName, label)
			sessMu.Unlock()

			log.Printf("Session %x: +pipe [%s / %s] from %s", sid[:4], legName, label, c.RemoteAddr())
		}(rawConn)
	}
}
