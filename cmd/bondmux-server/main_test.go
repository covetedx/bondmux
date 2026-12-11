package main

import (
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/covetedx/bondmux/internal/config"
	"github.com/covetedx/bondmux/internal/proto"
)

func TestPrivateIPBlocking(t *testing.T) {
	privates := []string{
		"127.0.0.1",
		"10.0.0.1",
		"169.254.169.254",
		"172.16.0.5",
		"192.168.1.1",
		"100.64.0.1",
		"0.0.0.1",
		"224.0.0.1",
		"239.255.255.250",
		"::1",
		"fc00::1",
		"fe80::1",
		"ff02::1",
	}
	for _, s := range privates {
		ip := net.ParseIP(s)
		if !isPrivateIP(ip) {
			t.Errorf("expected %s to be treated as private IP", s)
		}
	}
	if isPrivateIP(net.ParseIP("1.1.1.1")) {
		t.Errorf("1.1.1.1 must not be treated as private")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	if c, err := safeDialPublic(false)(ln.Addr().String()); err == nil {
		c.Close()
		t.Fatalf("expected safeDialPublic(false) to block loopback target")
	}
	c, err := safeDialPublic(true)(ln.Addr().String())
	if err != nil {
		t.Fatalf("expected safeDialPublic(true) to allow loopback target: %v", err)
	}
	c.Close()
}

func TestBuildPublicURIAndEnvToken(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "server.json")

	t.Setenv("BONDMUX_TOKEN", "deterministic-docker-token")
	cfg, err := loadOrInitServerConfig(cfgPath, "0.0.0.0:10550", "")
	if err != nil {
		t.Fatalf("loadOrInitServerConfig: %v", err)
	}
	if cfg.Token != "deterministic-docker-token" {
		t.Fatalf("expected BONDMUX_TOKEN to be used, got %q", cfg.Token)
	}
	if cfg.PinSHA256 == "" || cfg.CertPEM == "" || cfg.KeyPEM == "" {
		t.Fatalf("expected generated cert/key/pin")
	}

	uriPlaceholder := buildPublicURI(cfg, "")
	if !strings.Contains(uriPlaceholder, "@<YOUR_SERVER_IP>:10550?") {
		t.Fatalf("expected placeholder host in URI, got %q", uriPlaceholder)
	}

	uriExplicit := buildPublicURI(cfg, "bond.example.com")
	parsed, err := config.ParseURI(uriExplicit)
	if err != nil {
		t.Fatalf("ParseURI(%q) failed: %v", uriExplicit, err)
	}
	if parsed.Server != "bond.example.com:10550" || parsed.Token != cfg.Token || parsed.PinSHA256 != cfg.PinSHA256 {
		t.Fatalf("unexpected parsed URI: %+v", parsed)
	}
}

func TestServerTLSHandshakeTimeout(t *testing.T) {
	certPEM, keyPEM, _, err := proto.GenerateSelfSignedTLS()
	if err != nil {
		t.Fatalf("GenerateSelfSignedTLS: %v", err)
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		_, err = acceptTLSWithTimeout(raw, tlsCfg, 150*time.Millisecond)
		if err == nil {
			t.Errorf("expected timeout error on silent TLS peer")
		}
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatalf("server TLS handshake did not time out")
	}
}

func TestDeploySystemdConfigWritableAndPreInitialized(t *testing.T) {
	unitBytes, err := os.ReadFile(filepath.Join("..", "..", "deploy", "bondmux-server.service"))
	if err != nil {
		t.Fatalf("read systemd unit: %v", err)
	}
	unit := string(unitBytes)
	if strings.Contains(unit, "ProtectSystem=full") && !strings.Contains(unit, "ReadWritePaths=/etc/bondmux") {
		t.Fatalf("systemd unit sets ProtectSystem=full without ReadWritePaths=/etc/bondmux (would fail with EROFS)")
	}

	shBytes, err := os.ReadFile(filepath.Join("..", "..", "deploy", "install.sh"))
	if err != nil {
		t.Fatalf("read install.sh: %v", err)
	}
	sh := string(shBytes)
	if strings.Contains(sh, "ProtectSystem=full") && !strings.Contains(sh, "ReadWritePaths=/etc/bondmux") {
		t.Fatalf("install.sh systemd unit sets ProtectSystem=full without ReadWritePaths=/etc/bondmux")
	}
	initIdx := strings.Index(sh, "-print-uri")
	enableIdx := strings.Index(sh, "systemctl enable --now")
	if initIdx == -1 || enableIdx == -1 || initIdx > enableIdx {
		t.Fatalf("install.sh must initialize /etc/bondmux/server.json before starting systemd service to avoid init race")
	}

	for name, content := range map[string]string{
		"deploy/bondmux-server.service": unit,
		"deploy/install.sh":               sh,
	} {
		if !strings.Contains(content, "User=bondmux") || !strings.Contains(content, "ProtectHome=true") {
			t.Fatalf("%s must run systemd service as unprivileged User=bondmux with ProtectHome=true", name)
		}
	}
	if !strings.Contains(sh, "68097bd680839cbc9d464a0edce4f7c333975e27a90246890e9f1078c7e702ad") ||
		!strings.Contains(sh, "756274ea4b68fa5535eb9fe2559889287d725a8da63c6aae4d5f23778c229f4b") {
		t.Fatalf("deploy/install.sh must verify official SHA-256 checksums when downloading temporary Go 1.24.2 toolchain")
	}
}

func TestPrivateIPBlockingExtendedRanges(t *testing.T) {
	extraPrivates := []string{
		"192.0.0.1",
		"198.18.0.1",
		"198.19.255.254",
		"240.0.0.1",
		"255.255.255.255",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b::7f00:1",
		"2002:7f00:1::1",
		"100::1",
	}
	for _, s := range extraPrivates {
		ip := net.ParseIP(s)
		if !isPrivateIP(ip) {
			t.Errorf("expected reserved/translated IP %s to be blocked as private", s)
		}
	}
}
