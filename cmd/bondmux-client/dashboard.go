package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/covetedx/bondmux/internal/config"
	"github.com/covetedx/bondmux/internal/netif"
)

//go:embed web/index.html
var dashboardHTML []byte

type socks5LegRequest struct {
	Name      string `json:"name"`
	ViaSocks5 string `json:"via_socks5"`
	Server    string `json:"server,omitempty"`
	Pipes     int    `json:"pipes,omitempty"`
	Disabled  bool   `json:"disabled,omitempty"`
}

type probeSocks5Request struct {
	Addresses []string `json:"addresses"`
}

type probeSocks5Result struct {
	Reachable bool   `json:"reachable"`
	Error     string `json:"error,omitempty"`
}

type connectRequest struct {
	URI             string             `json:"uri"`
	Server          string             `json:"server"`
	Token           string             `json:"token"`
	PinSHA256       string             `json:"pin_sha256"`
	InsecureSkipPin bool               `json:"insecure_skip_pin"`
	AutoLegs        *bool              `json:"auto_legs"`
	Legs            []string           `json:"legs"`
	Socks5Legs      []socks5LegRequest `json:"socks5_legs"`
	PipesPerLeg     int                `json:"pipes_per_leg"`
	Save            bool               `json:"save"`
}

type sysProxyRequest struct {
	Enabled bool `json:"enabled"`
}

func isLocalhostHost(hostport string) bool {
	h := hostport
	if parsedHost, _, err := net.SplitHostPort(hostport); err == nil {
		h = parsedHost
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func checkLocalPostOrigin(r *http.Request) bool {
	if !isLocalhostHost(r.Host) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}

	return strings.EqualFold(u.Host, r.Host)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func buildLegsFromSlice(items []string, pipesPerLeg int) []config.LegConfig {
	if pipesPerLeg <= 0 {
		pipesPerLeg = config.DefaultPipesPerLeg
	}
	var out []config.LegConfig
	for _, raw := range items {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		leg := config.LegConfig{Name: item, Pipes: pipesPerLeg}
		if ip := net.ParseIP(item); ip != nil {
			leg.LocalIP = ip.String()
		} else {
			leg.Interface = item
		}
		out = append(out, leg)
	}
	return out
}

func buildSocks5Legs(items []socks5LegRequest, pipesPerLeg int) []config.LegConfig {
	if pipesPerLeg <= 0 {
		pipesPerLeg = config.DefaultPipesPerLeg
	}
	var out []config.LegConfig
	for _, item := range items {
		addr := strings.TrimSpace(item.ViaSocks5)
		if addr == "" {
			continue
		}
		p := item.Pipes
		if p <= 0 {
			p = pipesPerLeg
		}
		name := strings.TrimSpace(item.Name)
		if name == "" {
			name = "SOCKS5-" + addr
		}
		out = append(out, config.LegConfig{
			Name:      name,
			ViaSocks5: addr,
			Server:    strings.TrimSpace(item.Server),
			Pipes:     p,
			Disabled:  item.Disabled,
		})
	}
	return out
}

func isLoopbackProbeHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func buildClientConfigFromRequest(mgr *ClientManager, req connectRequest) (*config.ClientConfig, error) {
	st := mgr.Status()
	prevCfg := mgr.LastConfig()

	extraSocks := buildSocks5Legs(req.Socks5Legs, req.PipesPerLeg)
	if req.Socks5Legs == nil && strings.TrimSpace(req.URI) == "" && prevCfg != nil {
		for _, l := range prevCfg.Legs {
			if l.ViaSocks5 != "" {
				if req.PipesPerLeg > 0 {
					l.Pipes = req.PipesPerLeg
				}
				extraSocks = append(extraSocks, l)
			}
		}
	}

	enabledSocks := 0
	for _, l := range extraSocks {
		if !l.Disabled {
			enabledSocks++
		}
	}

	autoLegs := true
	if req.AutoLegs != nil {
		autoLegs = *req.AutoLegs
	} else if len(req.Legs) > 0 || enabledSocks > 0 {
		autoLegs = false
	}
	if !autoLegs && len(req.Legs) == 0 && enabledSocks == 0 {
		return nil, errors.New("select at least one network adapter, enable a SOCKS5 link, or enable Auto-Detect")
	}

	sysProxyPref := st.SystemProxyEnabled
	if prevCfg != nil && prevCfg.SystemProxy {
		sysProxyPref = true
	}
	cfg := &config.ClientConfig{
		Server:          strings.TrimSpace(req.Server),
		Token:           strings.TrimSpace(req.Token),
		PinSHA256:       strings.TrimSpace(req.PinSHA256),
		InsecureSkipPin: req.InsecureSkipPin,
		AutoLegs:        autoLegs,
		SystemProxy:     sysProxyPref,
		PipesPerLeg:     req.PipesPerLeg,
		Socks5Listen:    st.Socks5Listen,
		HttpListen:      st.HttpListen,
		StatsListen:     st.StatsListen,
	}
	if strings.TrimSpace(req.URI) != "" {
		u, err := config.ParseURI(req.URI)
		if err != nil {
			return nil, err
		}
		cfg.Server = u.Server
		cfg.Token = u.Token
		cfg.PinSHA256 = u.PinSHA256
		cfg.InsecureSkipPin = u.InsecureSkipPin
	} else if cfg.Token == "" {
		if prevCfg != nil && (cfg.Server == "" || strings.EqualFold(cfg.Server, prevCfg.Server)) {
			cfg.Server = prevCfg.Server
			cfg.Token = prevCfg.Token
			if cfg.PinSHA256 == "" {
				cfg.PinSHA256 = prevCfg.PinSHA256
				cfg.InsecureSkipPin = prevCfg.InsecureSkipPin
			}
		}
	}

	if !autoLegs {
		cfg.Legs = append(buildLegsFromSlice(req.Legs, cfg.PipesPerLeg), extraSocks...)
	} else {
		cfg.AutoLegs = true
		cfg.Legs = extraSocks
	}

	if err := config.ValidateClient(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func NewDashboardHandler(mgr *ClientManager, listIfaces func() ([]netif.InterfaceInfo, error)) http.Handler {
	if listIfaces == nil {
		listIfaces = netif.List
	}
	m := http.NewServeMux()

	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(dashboardHTML)
	})

	m.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, mgr.RawLegStats())
	})

	m.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, mgr.Status())
	})

	m.HandleFunc("/api/interfaces", func(w http.ResponseWriter, r *http.Request) {
		ifaces, err := listIfaces()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, ifaces)
	})

	m.HandleFunc("/api/connect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		if !checkLocalPostOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin/host"})
			return
		}

		var req connectRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}

		cfg, err := buildClientConfigFromRequest(mgr, req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := mgr.Connect(cfg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		resp := map[string]any{
			"ok":     true,
			"server": cfg.Server,
		}
		if req.Save && mgr.ConfigPath() != "" {
			if err := config.SaveClient(mgr.ConfigPath(), cfg); err != nil {
				resp["save_warning"] = err.Error()
			}
		}
		writeJSON(w, http.StatusOK, resp)
	})

	m.HandleFunc("/api/save", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		if !checkLocalPostOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin/host"})
			return
		}

		var req connectRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}

		cfg, err := buildClientConfigFromRequest(mgr, req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := mgr.SaveConfig(cfg, true); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save config: " + err.Error()})
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"saved":  mgr.ConfigPath() != "",
			"server": cfg.Server,
		})
	})

	m.HandleFunc("/api/probe-socks5", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		if !checkLocalPostOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin/host"})
			return
		}

		var req probeSocks5Request
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}

		const maxProbeAddrs = 16
		unique := make([]string, 0, len(req.Addresses))
		seen := make(map[string]struct{}, len(req.Addresses))
		for _, raw := range req.Addresses {
			addr := strings.TrimSpace(raw)
			if addr == "" {
				continue
			}
			if _, ok := seen[addr]; ok {
				continue
			}
			seen[addr] = struct{}{}
			unique = append(unique, addr)
			if len(unique) >= maxProbeAddrs {
				break
			}
		}

		results := make(map[string]probeSocks5Result, len(unique))
		targets := make([]string, 0, len(unique))
		for _, addr := range unique {
			host, port, err := net.SplitHostPort(addr)
			if err != nil || host == "" || port == "" {
				results[addr] = probeSocks5Result{Reachable: false, Error: "invalid host:port"}
				continue
			}
			if !isLoopbackProbeHost(host) {
				results[addr] = probeSocks5Result{Reachable: false, Error: "only local loopback addresses can be probed"}
				continue
			}
			targets = append(targets, addr)
		}

		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, addr := range targets {
			wg.Add(1)
			go func(target string) {
				defer wg.Done()
				conn, dialErr := net.DialTimeout("tcp", target, 250*time.Millisecond)
				if dialErr == nil {
					_ = conn.Close()
					mu.Lock()
					results[target] = probeSocks5Result{Reachable: true}
					mu.Unlock()
					return
				}
				mu.Lock()
				results[target] = probeSocks5Result{Reachable: false, Error: "port closed"}
				mu.Unlock()
			}(addr)
		}
		wg.Wait()

		writeJSON(w, http.StatusOK, map[string]any{"results": results})
	})

	m.HandleFunc("/api/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		if !checkLocalPostOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin/host"})
			return
		}
		mgr.Disconnect()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	m.HandleFunc("/api/sysproxy", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		if !checkLocalPostOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden origin/host"})
			return
		}
		var req sysProxyRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		if err := mgr.SetSystemProxy(req.Enabled); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		mgr.UpdateSavedSystemProxy(req.Enabled)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": req.Enabled})
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLocalhostHost(r.Host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden host"})
			return
		}
		m.ServeHTTP(w, r)
	})
}
