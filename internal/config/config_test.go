package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestURIRoundTripAndIPv6(t *testing.T) {
	cases := []struct {
		hostPort string
		token    string
		pin      string
	}{
		{"203.0.113.10:10550", "tok_ABC-123", "pinHash_XYZ-789"},
		{"bond.example.com:443", "anotherToken", "anotherPin"},
		{"[2001:db8::1]:10550", "ipv6Tok", "ipv6Pin"},
	}

	for _, tc := range cases {
		uri := FormatURI(tc.hostPort, tc.token, tc.pin)
		parsed, err := ParseURI(uri)
		if err != nil {
			t.Fatalf("ParseURI(%q) failed: %v", uri, err)
		}
		if parsed.Server != tc.hostPort || parsed.Token != tc.token || parsed.PinSHA256 != tc.pin || parsed.InsecureSkipPin {
			t.Fatalf("round-trip mismatch for %q: got %+v", uri, parsed)
		}
	}

	insec, err := ParseURI("bondmux://tok1@203.0.113.10:10550?insecure=1")
	if err != nil || !insec.InsecureSkipPin || insec.PinSHA256 != "" {
		t.Fatalf("expected insecure=1 to parse cleanly: %+v err=%v", insec, err)
	}

	badURIs := []string{
		"http://tok@203.0.113.10:10550?pin=abc",
		"bondmux://203.0.113.10:10550?pin=abc",
		"bondmux://tok@203.0.113.10:10550",
		"bondmux://tok@203.0.113.10?pin=abc",
	}
	for _, u := range badURIs {
		if _, err := ParseURI(u); err == nil {
			t.Errorf("expected ParseURI(%q) to fail", u)
		}
	}
}

func TestValidateClientStrictPin(t *testing.T) {
	cfg := &ClientConfig{
		Server: "203.0.113.10:10550",
		Token:  "secret",
	}
	if err := ValidateClient(cfg); err == nil {
		t.Fatalf("expected ValidateClient to reject empty pin without InsecureSkipPin")
	}

	cfg.PinSHA256 = "validPin123"
	if err := ValidateClient(cfg); err != nil {
		t.Fatalf("expected valid config to pass: %v", err)
	}
	if cfg.Socks5Listen != DefaultSocks5Listen || cfg.HttpListen != DefaultHTTPListen || cfg.StatsListen != DefaultStatsListen || cfg.PipesPerLeg != DefaultPipesPerLeg {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
}

func TestCLIOverridesPrecedence(t *testing.T) {
	dir := t.TempDir()
	stalePath := filepath.Join(dir, "client.json")
	staleCfg := &ClientConfig{
		Server:    "198.51.100.9:10550",
		Token:     "stale-token",
		PinSHA256: "stale-pin",
		Legs:      []LegConfig{{Name: "OldLeg", Interface: "eth99"}},
	}
	if err := SaveClient(stalePath, staleCfg); err != nil {
		t.Fatalf("SaveClient stale: %v", err)
	}

	cfg, standby, err := BuildClientConfig(CLIOverrides{
		ConfigPath:     stalePath,
		ConfigExplicit: false,
		URI:            "bondmux://freshTok@203.0.113.5:10550?pin=freshPin",
	})
	if err != nil || standby {
		t.Fatalf("expected connected config from URI: standby=%v err=%v", standby, err)
	}
	if cfg.Server != "203.0.113.5:10550" || cfg.Token != "freshTok" || !cfg.AutoLegs || len(cfg.Legs) != 0 {
		t.Fatalf("CLI URI precedence violated: %+v", cfg)
	}

	cfg2, standby2, err := BuildClientConfig(CLIOverrides{
		ConfigPath:     stalePath,
		ConfigExplicit: true,
		LegsCSV:        "Wi-Fi,USB0",
		PipesPerLeg:    6,
	})
	if err != nil || standby2 {
		t.Fatalf("explicit config + legs failed: standby=%v err=%v", standby2, err)
	}
	if cfg2.Server != "198.51.100.9:10550" || len(cfg2.Legs) != 2 || cfg2.Legs[0].Interface != "Wi-Fi" || cfg2.Legs[1].Pipes != 6 {
		t.Fatalf("unexpected merged config: %+v", cfg2)
	}

	missingPath := filepath.Join(dir, "does-not-exist.json")
	cfg3, standby3, err := BuildClientConfig(CLIOverrides{
		ConfigPath:     missingPath,
		ConfigExplicit: false,
	})
	if err != nil || !standby3 || cfg3.StatsListen != DefaultStatsListen {
		t.Fatalf("expected standby mode when no config/URI: cfg=%+v standby=%v err=%v", cfg3, standby3, err)
	}

	if _, _, err := BuildClientConfig(CLIOverrides{
		ConfigPath:     missingPath,
		ConfigExplicit: true,
	}); err == nil {
		t.Fatalf("expected error when explicit -config file does not exist")
	}

	cfgPipes, _, err := BuildClientConfig(CLIOverrides{
		ConfigPath:     stalePath,
		ConfigExplicit: true,
		PipesPerLeg:    8,
	})
	if err != nil {
		t.Fatalf("explicit config + pipes failed: %v", err)
	}
	if cfgPipes.PipesPerLeg != 8 || len(cfgPipes.Legs) != 1 || cfgPipes.Legs[0].Pipes != 8 {
		t.Fatalf("expected -pipes 8 to override loaded leg pipe count, got %+v", cfgPipes)
	}
}

func TestSaveAndLoadClient(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "client.json")
	in := &ClientConfig{
		Server:       "203.0.113.20:10550",
		Token:        "tok123",
		PinSHA256:    "pin123",
		AutoLegs:     true,
		PipesPerLeg:  4,
		Socks5Listen: "127.0.0.1:10880",
		HttpListen:   "127.0.0.1:10881",
		StatsListen:  "127.0.0.1:10882",
	}
	if err := SaveClient(path, in); err != nil {
		t.Fatalf("SaveClient failed: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("saved file missing: %v", err)
	}
	out, err := LoadClient(path)
	if err != nil {
		t.Fatalf("LoadClient failed: %v", err)
	}
	if out.Server != in.Server || out.Token != in.Token || out.PinSHA256 != in.PinSHA256 || !out.AutoLegs {
		t.Fatalf("loaded mismatch: %+v vs %+v", out, in)
	}
}

func TestValidateClientRejectsPlaceholderHosts(t *testing.T) {
	placeholders := []string{
		"YOUR_SERVER_IP:10550",
		"<YOUR_SERVER_IP>:10550",
		"SUNUCU_IP:10550",
		"your-server:10550",
	}
	for _, hostPort := range placeholders {
		cfg := &ClientConfig{
			Server:    hostPort,
			Token:     "tok123",
			PinSHA256: "pin123",
		}
		if err := ValidateClient(cfg); err == nil {
			t.Errorf("expected placeholder server %q to be rejected", hostPort)
		}
	}
}

func TestSystemProxyConfigPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.json")
	in := &ClientConfig{
		Server:      "203.0.113.20:10550",
		Token:       "tok123",
		PinSHA256:   "pin123",
		AutoLegs:    true,
		SystemProxy: true,
	}
	if err := SaveClient(path, in); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	cfg, standby, err := BuildClientConfig(CLIOverrides{ConfigPath: path})
	if err != nil || standby || !cfg.SystemProxy {
		t.Fatalf("expected SystemProxy=true loaded from client.json, got cfg=%+v standby=%v err=%v", cfg, standby, err)
	}
}

func TestLegConfigDisabledAndViaSocks5Validation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.json")

	// All legs disabled with auto_legs=false must be rejected.
	allDisabled := &ClientConfig{
		Server:    "203.0.113.20:10550",
		Token:     "tok123",
		PinSHA256: "pin123",
		AutoLegs:  false,
		Legs: []LegConfig{
			{Name: "Xray", ViaSocks5: "127.0.0.1:20802", Disabled: true},
		},
	}
	if err := ValidateClient(allDisabled); err == nil {
		t.Fatalf("expected error when auto_legs=false and all legs are disabled")
	}

	// Enabled physical leg + disabled SOCKS5 leg must validate and round-trip cleanly.
	mixed := &ClientConfig{
		Server:    "203.0.113.20:10550",
		Token:     "tok123",
		PinSHA256: "pin123",
		AutoLegs:  false,
		Legs: []LegConfig{
			{Name: "Wi-Fi", Interface: "Wi-Fi", Pipes: 4},
			{Name: "Xray-Mobile", ViaSocks5: "127.0.0.1:20802", Server: "127.0.0.1:10550", Pipes: 4, Disabled: true},
		},
	}
	if err := ValidateClient(mixed); err != nil {
		t.Fatalf("ValidateClient mixed failed: %v", err)
	}
	if err := SaveClient(path, mixed); err != nil {
		t.Fatalf("SaveClient mixed failed: %v", err)
	}
	loaded, err := LoadClient(path)
	if err != nil {
		t.Fatalf("LoadClient mixed failed: %v", err)
	}
	if len(loaded.Legs) != 2 || loaded.Legs[0].Disabled || !loaded.Legs[1].Disabled || loaded.Legs[1].ViaSocks5 != "127.0.0.1:20802" {
		t.Fatalf("unexpected round-trip legs: %+v", loaded.Legs)
	}
}
