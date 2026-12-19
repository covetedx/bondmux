package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultServerListen = "0.0.0.0:10550"
	DefaultStatusListen = "127.0.0.1:10551"
	DefaultSocks5Listen = "127.0.0.1:10880"
	DefaultHTTPListen   = "127.0.0.1:10881"
	DefaultStatsListen  = "127.0.0.1:10882"
	DefaultPipesPerLeg  = 4
)

type ServerConfig struct {
	Listen     string `json:"listen"`
	StatusAddr string `json:"status_listen"`
	Token      string `json:"token"`
	CertPEM    string `json:"cert_pem"`
	KeyPEM     string `json:"key_pem"`
	PinSHA256  string `json:"pin_sha256"`
}

type LegConfig struct {
	Name      string `json:"name"`
	Interface string `json:"interface,omitempty"`
	LocalIP   string `json:"local_ip,omitempty"`
	ViaSocks5 string `json:"via_socks5,omitempty"`
	Server    string `json:"server,omitempty"`
	Pipes     int    `json:"pipes,omitempty"`
	Disabled  bool   `json:"disabled,omitempty"`
}

type ClientConfig struct {
	Server          string      `json:"server"`
	Token           string      `json:"token"`
	PinSHA256       string      `json:"pin_sha256"`
	InsecureSkipPin bool        `json:"insecure_skip_pin,omitempty"`
	AutoLegs        bool        `json:"auto_legs,omitempty"`
	SystemProxy     bool        `json:"system_proxy,omitempty"`
	PipesPerLeg     int         `json:"pipes_per_leg,omitempty"`
	Socks5Listen    string      `json:"socks5_listen,omitempty"`
	HttpListen      string      `json:"http_listen,omitempty"`
	StatsListen     string      `json:"stats_listen,omitempty"`
	Legs            []LegConfig `json:"legs,omitempty"`
}

type URIInfo struct {
	Server          string
	Token           string
	PinSHA256       string
	InsecureSkipPin bool
}

type CLIOverrides struct {
	ConfigPath          string
	ConfigExplicit      bool
	URI                 string
	AutoLegs            bool
	AutoExplicit        bool
	LegsCSV             string
	PipesPerLeg         int
	Socks5Listen        string
	HttpListen          string
	StatsListen         string
	SystemProxy         bool
	SystemProxyExplicit bool
}

func FormatURI(hostPort, token, pin string) string {
	u := &url.URL{
		Scheme: "bondmux",
		User:   url.User(token),
		Host:   hostPort,
	}
	q := url.Values{}
	if pin != "" {
		q.Set("pin", pin)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func ParseURI(raw string) (URIInfo, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return URIInfo{}, fmt.Errorf("invalid URI: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "bondmux") {
		return URIInfo{}, fmt.Errorf("unsupported URI scheme %q (expected bondmux)", u.Scheme)
	}
	if u.User == nil || strings.TrimSpace(u.User.Username()) == "" {
		return URIInfo{}, errors.New("URI is missing auth token")
	}
	if u.Host == "" {
		return URIInfo{}, errors.New("URI is missing server host:port")
	}
	if _, port, err := net.SplitHostPort(u.Host); err != nil || port == "" {
		return URIInfo{}, fmt.Errorf("URI host %q must include port (e.g. host:10550)", u.Host)
	}
	q := u.Query()
	pin := strings.TrimSpace(q.Get("pin"))
	insec := q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true")
	if pin == "" && !insec {
		return URIInfo{}, errors.New("URI is missing ?pin=<sha256> (or explicit &insecure=1)")
	}
	return URIInfo{
		Server:          u.Host,
		Token:           u.User.Username(),
		PinSHA256:       pin,
		InsecureSkipPin: insec,
	}, nil
}

func ApplyClientDefaults(cfg *ClientConfig) {
	if cfg.Socks5Listen == "" {
		cfg.Socks5Listen = DefaultSocks5Listen
	}
	if cfg.HttpListen == "" {
		cfg.HttpListen = DefaultHTTPListen
	}
	if cfg.StatsListen == "" {
		cfg.StatsListen = DefaultStatsListen
	}
	if cfg.PipesPerLeg <= 0 {
		cfg.PipesPerLeg = DefaultPipesPerLeg
	}
	for i := range cfg.Legs {
		cfg.Legs[i].Name = strings.TrimSpace(cfg.Legs[i].Name)
		cfg.Legs[i].Interface = strings.TrimSpace(cfg.Legs[i].Interface)
		cfg.Legs[i].LocalIP = strings.TrimSpace(cfg.Legs[i].LocalIP)
		cfg.Legs[i].ViaSocks5 = strings.TrimSpace(cfg.Legs[i].ViaSocks5)
		cfg.Legs[i].Server = strings.TrimSpace(cfg.Legs[i].Server)
		if cfg.Legs[i].Pipes <= 0 {
			cfg.Legs[i].Pipes = cfg.PipesPerLeg
		}
		if cfg.Legs[i].Name == "" {
			switch {
			case cfg.Legs[i].Interface != "":
				cfg.Legs[i].Name = cfg.Legs[i].Interface
			case cfg.Legs[i].LocalIP != "":
				cfg.Legs[i].Name = cfg.Legs[i].LocalIP
			case cfg.Legs[i].ViaSocks5 != "":
				cfg.Legs[i].Name = "SOCKS5-" + cfg.Legs[i].ViaSocks5
			default:
				cfg.Legs[i].Name = fmt.Sprintf("Leg-%d", i+1)
			}
		}
	}
}

func ValidateClient(cfg *ClientConfig) error {
	if cfg == nil {
		return errors.New("nil client config")
	}
	cfg.Server = strings.TrimSpace(cfg.Server)
	cfg.Token = strings.TrimSpace(cfg.Token)
	cfg.PinSHA256 = strings.TrimSpace(cfg.PinSHA256)

	if cfg.Server == "" {
		return errors.New("server address is required")
	}
	host, _, err := net.SplitHostPort(cfg.Server)
	if err != nil {
		return fmt.Errorf("invalid server host:port %q: %w", cfg.Server, err)
	}
	switch strings.ToLower(strings.Trim(host, "<>[]")) {
	case "your_server_ip", "sunucu_ip", "your-server":
		return errors.New("replace placeholder server address (YOUR_SERVER_IP) with your real VPS IP or domain")
	}
	if cfg.Token == "" {
		return errors.New("auth token is required")
	}
	if cfg.PinSHA256 == "" && !cfg.InsecureSkipPin {
		return errors.New("pin_sha256 is required unless insecure_skip_pin is true")
	}
	ApplyClientDefaults(cfg)
	enabledLegs := 0
	for i, leg := range cfg.Legs {
		if leg.ViaSocks5 != "" {
			if h, p, err := net.SplitHostPort(leg.ViaSocks5); err != nil || h == "" || p == "" {
				return fmt.Errorf("leg %d (%s) invalid via_socks5 host:port %q", i+1, leg.Name, leg.ViaSocks5)
			}
		}
		if leg.Server != "" {
			if h, p, err := net.SplitHostPort(leg.Server); err != nil || h == "" || p == "" {
				return fmt.Errorf("leg %d (%s) invalid server host:port %q", i+1, leg.Name, leg.Server)
			}
		}
		if !leg.Disabled {
			enabledLegs++
		}
	}
	if !cfg.AutoLegs && len(cfg.Legs) == 0 {
		cfg.AutoLegs = true
	} else if !cfg.AutoLegs && enabledLegs == 0 {
		return errors.New("at least one leg must be enabled when auto_legs is false")
	}
	return nil
}

func ParseLegsCSV(csv string, pipesPerLeg int) []LegConfig {
	if pipesPerLeg <= 0 {
		pipesPerLeg = DefaultPipesPerLeg
	}
	parts := strings.Split(csv, ",")
	var out []LegConfig
	for _, raw := range parts {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		leg := LegConfig{Name: item, Pipes: pipesPerLeg}
		if ip := net.ParseIP(item); ip != nil {
			leg.LocalIP = ip.String()
		} else {
			leg.Interface = item
		}
		out = append(out, leg)
	}
	return out
}

func LoadClient(path string) (*ClientConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg ClientConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("invalid client config JSON: %w", err)
	}
	ApplyClientDefaults(&cfg)
	return &cfg, nil
}

func SaveClient(path string, cfg *ClientConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func BuildClientConfig(opts CLIOverrides) (*ClientConfig, bool, error) {
	var cfg *ClientConfig

	useFile := opts.ConfigExplicit || (strings.TrimSpace(opts.URI) == "" && opts.ConfigPath != "")
	if useFile {
		loaded, err := LoadClient(opts.ConfigPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && !opts.ConfigExplicit {
				standbyCfg := &ClientConfig{
					AutoLegs:     true,
					PipesPerLeg:  opts.PipesPerLeg,
					Socks5Listen: opts.Socks5Listen,
					HttpListen:   opts.HttpListen,
					StatsListen:  opts.StatsListen,
				}
				ApplyClientDefaults(standbyCfg)
				return standbyCfg, true, nil
			}
			return nil, false, err
		}
		cfg = loaded
	} else {
		cfg = &ClientConfig{}
	}

	if strings.TrimSpace(opts.URI) != "" {
		u, err := ParseURI(opts.URI)
		if err != nil {
			return nil, false, err
		}
		cfg.Server = u.Server
		cfg.Token = u.Token
		cfg.PinSHA256 = u.PinSHA256
		cfg.InsecureSkipPin = u.InsecureSkipPin
	}

	if opts.PipesPerLeg > 0 {
		cfg.PipesPerLeg = opts.PipesPerLeg
		for i := range cfg.Legs {
			cfg.Legs[i].Pipes = opts.PipesPerLeg
		}
	}
	if opts.Socks5Listen != "" {
		cfg.Socks5Listen = opts.Socks5Listen
	}
	if opts.HttpListen != "" {
		cfg.HttpListen = opts.HttpListen
	}
	if opts.StatsListen != "" {
		cfg.StatsListen = opts.StatsListen
	}
	if opts.SystemProxyExplicit {
		cfg.SystemProxy = opts.SystemProxy
	}

	if strings.TrimSpace(opts.LegsCSV) != "" {
		cfg.Legs = ParseLegsCSV(opts.LegsCSV, cfg.PipesPerLeg)
		cfg.AutoLegs = false
	} else if opts.AutoExplicit {
		cfg.AutoLegs = opts.AutoLegs
		if cfg.AutoLegs {
			cfg.Legs = nil
		}
	} else if strings.TrimSpace(opts.URI) != "" && !opts.ConfigExplicit {
		cfg.AutoLegs = true
		cfg.Legs = nil
	}

	if err := ValidateClient(cfg); err != nil {
		return nil, false, err
	}
	return cfg, false, nil
}
