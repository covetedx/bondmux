package main

import (
	_ "embed"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"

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
		})
	}
	return out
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

		autoLegs := true
		if req.AutoLegs != nil {
			autoLegs = *req.AutoLegs
		} else if len(req.Legs) > 0 || len(extraSocks) > 0 {
			autoLegs = false
		}
		if !autoLegs && len(req.Legs) == 0 && len(extraSocks) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "select at least one network adapter, add a SOCKS5 link, or enable Auto-Detect"})
			return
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
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			cfg.Server = u.Server
			cfg.Token = u.Token
			cfg.PinSHA256 = u.PinSHA256
			cfg.InsecureSkipPin = u.InsecureSkipPin
		} else if cfg.Token == "" {

			if prev := mgr.LastConfig(); prev != nil && (cfg.Server == "" || strings.EqualFold(cfg.Server, prev.Server)) {
				cfg.Server = prev.Server
				cfg.Token = prev.Token
				if cfg.PinSHA256 == "" {
					cfg.PinSHA256 = prev.PinSHA256
					cfg.InsecureSkipPin = prev.InsecureSkipPin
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
