package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/covetedx/bondmux/internal/config"
	"github.com/covetedx/bondmux/internal/netif"
)

func TestDashboardRoutesAndStandby(t *testing.T) {
	mgr := NewClientManager(filepath.Join(t.TempDir(), "client.json"), func() ([]netif.InterfaceInfo, error) {
		return []netif.InterfaceInfo{
			{Name: "Wi-Fi", IPv4: "192.168.1.5", Kind: "Wi-Fi", Up: true, AutoEligible: true},
		}, nil
	})
	defer mgr.Shutdown()

	h := NewDashboardHandler(mgr, func() ([]netif.InterfaceInfo, error) {
		return []netif.InterfaceInfo{
			{Name: "Wi-Fi", IPv4: "192.168.1.5", Kind: "Wi-Fi", Up: true, AutoEligible: true},
			{Name: "USB0", IPv4: "192.168.42.10", Kind: "USB Mobile", Up: true, AutoEligible: true},
		}, nil
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10882/", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BondMux") {
		t.Fatalf("GET / failed: code=%d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10882/stats", nil))
	if rec.Code != http.StatusOK || !strings.HasPrefix(strings.TrimSpace(rec.Body.String()), "[") {
		t.Fatalf("GET /stats invalid: code=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10882/api/status", nil))
	var st StatusSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || st.State != "standby" {
		t.Fatalf("GET /api/status unexpected: err=%v st=%+v", err, st)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10882/api/interfaces", nil))
	var ifaces []netif.InterfaceInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &ifaces); err != nil || len(ifaces) != 2 {
		t.Fatalf("GET /api/interfaces unexpected: err=%v len=%d", err, len(ifaces))
	}
}

func TestDashboardOriginAndHostProtection(t *testing.T) {
	mgr := NewClientManager(filepath.Join(t.TempDir(), "client.json"), nil)
	defer mgr.Shutdown()
	h := NewDashboardHandler(mgr, nil)

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/disconnect", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", rec.Code)
	}

	req2 := httptest.NewRequest(http.MethodPost, "http://evil.example:10882/api/sysproxy", bytes.NewBufferString(`{"enabled":true}`))
	req2.Host = "evil.example:10882"
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-localhost Host header on POST, got %d", rec2.Code)
	}

	for _, path := range []string{"/", "/stats", "/api/status", "/api/interfaces"} {
		greq := httptest.NewRequest(http.MethodGet, "http://evil.example:10882"+path, nil)
		greq.Host = "evil.example:10882"
		grec := httptest.NewRecorder()
		h.ServeHTTP(grec, greq)
		if grec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for DNS-rebound GET %s, got %d", path, grec.Code)
		}
	}

	req3 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/disconnect", nil)
	req3.Host = "127.0.0.1:10882"
	req3.Header.Set("Origin", "http://localhost:3000")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-port localhost Origin on POST, got %d", rec3.Code)
	}
}

func TestDashboardLegsWithCommasStatsAndSaveWarning(t *testing.T) {
	srvAddr, token, pin, stopSrv := startInProcessBondServer(t)
	defer stopSrv()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "client.json")
	mgr := NewClientManager(cfgPath, nil)
	mgr.SetProxyAddrs("127.0.0.1:11880", "127.0.0.1:11881")
	mgr.SetStatsAddr("127.0.0.1:11882")
	defer mgr.Shutdown()
	h := NewDashboardHandler(mgr, nil)

	body, _ := json.Marshal(map[string]any{
		"uri":           config.FormatURI(srvAddr, token, pin),
		"auto_legs":     false,
		"legs":          []string{"USB, Ethernet Adapter"},
		"pipes_per_leg": 2,
		"save":          true,
	})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:11882/api/connect", bytes.NewReader(body))
	req.Host = "127.0.0.1:11882"
	req.Header.Set("Origin", "http://127.0.0.1:11882")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("connect failed: %d %s", rec.Code, rec.Body.String())
	}

	loaded, err := config.LoadClient(cfgPath)
	if err != nil {
		t.Fatalf("LoadClient: %v", err)
	}
	if len(loaded.Legs) != 1 || loaded.Legs[0].Interface != "USB, Ethernet Adapter" {
		t.Fatalf("comma in adapter name was split: %+v", loaded.Legs)
	}
	if loaded.StatsListen != "127.0.0.1:11882" {
		t.Fatalf("custom StatsListen was lost on save: got %q", loaded.StatsListen)
	}

	disc := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:11882/api/disconnect", nil)
	disc.Host = "127.0.0.1:11882"
	disc.Header.Set("Origin", "http://127.0.0.1:11882")
	h.ServeHTTP(httptest.NewRecorder(), disc)

	reconn := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:11882/api/connect", bytes.NewBufferString(`{"auto_legs":true,"pipes_per_leg":2}`))
	reconn.Host = "127.0.0.1:11882"
	reconn.Header.Set("Origin", "http://127.0.0.1:11882")
	reconnRec := httptest.NewRecorder()
	h.ServeHTTP(reconnRec, reconn)
	if reconnRec.Code != http.StatusOK {
		t.Fatalf("expected reconnect using existing server config to succeed, got %d %s", reconnRec.Code, reconnRec.Body.String())
	}
}

func TestDashboardHTMLNoInnerHTMLXSS(t *testing.T) {
	html := string(dashboardHTML)
	if strings.Contains(html, "st.last_error") && strings.Contains(html, "innerHTML") {
		if strings.Contains(html, "l.leg_name") && strings.Contains(html, "card.innerHTML") {
			t.Fatalf("dashboard HTML uses unsafe innerHTML with leg_name/last_error")
		}
	}
	if strings.Contains(html, "innerHTML") {
		t.Fatalf("dashboard HTML must use DOM textContent instead of innerHTML")
	}
	if !strings.Contains(html, "manualSelection") || !strings.Contains(html, "await navigator.clipboard.writeText") || !strings.Contains(html, "socks5_legs") || !strings.Contains(html, "/api/save") || !strings.Contains(html, "/api/probe-socks5") {
		t.Fatalf("dashboard HTML missing expected UI controls or API calls")
	}
}

func TestDashboardBrowserURLNormalization(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:10882": "http://127.0.0.1:10882/",
		"0.0.0.0:10882":   "http://127.0.0.1:10882/",
		"[::]:10882":      "http://127.0.0.1:10882/",
		":10882":          "http://127.0.0.1:10882/",
		"localhost:9090":  "http://localhost:9090/",
	}
	for in, want := range cases {
		if got := dashboardBrowserURL(in); got != want {
			t.Errorf("dashboardBrowserURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDashboardReconnectWithPrefilledServerAndManualZeroLegs(t *testing.T) {
	srvAddr, token, pin, stopSrv := startInProcessBondServer(t)
	defer stopSrv()

	cfgPath := filepath.Join(t.TempDir(), "client.json")
	mgr := NewClientManager(cfgPath, nil)
	defer mgr.Shutdown()
	h := NewDashboardHandler(mgr, nil)

	initBody, _ := json.Marshal(map[string]any{
		"uri":           config.FormatURI(srvAddr, token, pin),
		"auto_legs":     true,
		"pipes_per_leg": 2,
	})
	req1 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/connect", bytes.NewReader(initBody))
	req1.Host = "127.0.0.1:10882"
	req1.Header.Set("Origin", "http://127.0.0.1:10882")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("initial connect failed: %d %s", rec1.Code, rec1.Body.String())
	}

	disc := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/disconnect", nil)
	disc.Host = "127.0.0.1:10882"
	disc.Header.Set("Origin", "http://127.0.0.1:10882")
	h.ServeHTTP(httptest.NewRecorder(), disc)

	reconnBody, _ := json.Marshal(map[string]any{
		"uri":           "",
		"server":        srvAddr,
		"token":         "",
		"pin_sha256":    "",
		"auto_legs":     true,
		"pipes_per_leg": 4,
	})
	reconnReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/connect", bytes.NewReader(reconnBody))
	reconnReq.Host = "127.0.0.1:10882"
	reconnReq.Header.Set("Origin", "http://127.0.0.1:10882")
	reconnRec := httptest.NewRecorder()
	h.ServeHTTP(reconnRec, reconnReq)
	if reconnRec.Code != http.StatusOK {
		t.Fatalf("Reconnect with pre-filled server field failed: %d %s", reconnRec.Code, reconnRec.Body.String())
	}

	zeroLegsBody := bytes.NewBufferString(`{"auto_legs":false,"legs":[],"pipes_per_leg":2}`)
	zeroReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/connect", zeroLegsBody)
	zeroReq.Host = "127.0.0.1:10882"
	zeroReq.Header.Set("Origin", "http://127.0.0.1:10882")
	zeroRec := httptest.NewRecorder()
	h.ServeHTTP(zeroRec, zeroReq)
	if zeroRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when auto_legs=false and 0 legs selected, got %d %s", zeroRec.Code, zeroRec.Body.String())
	}
}

func TestDashboardConnectAndDisconnectFlow(t *testing.T) {
	srvAddr, token, pin, stopSrv := startInProcessBondServer(t)
	defer stopSrv()

	cfgPath := filepath.Join(t.TempDir(), "client.json")
	mgr := NewClientManager(cfgPath, func() ([]netif.InterfaceInfo, error) {
		return []netif.InterfaceInfo{
			{Name: "LoopA", IPv4: "", Kind: "Ethernet", Up: true, AutoEligible: true},
		}, nil
	})
	defer mgr.Shutdown()
	h := NewDashboardHandler(mgr, nil)

	badReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/connect", bytes.NewBufferString(`{"uri":"http://not-bondmux"}`))
	badReq.Header.Set("Origin", "http://127.0.0.1:10882")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid URI, got %d (%s)", badRec.Code, badRec.Body.String())
	}

	uri := config.FormatURI(srvAddr, token, pin)
	body, _ := json.Marshal(map[string]any{
		"uri":           uri,
		"auto_legs":     true,
		"pipes_per_leg": 2,
		"save":          true,
	})
	okReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/connect", bytes.NewReader(body))
	okReq.Header.Set("Origin", "http://127.0.0.1:10882")
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid /api/connect, got %d (%s)", okRec.Code, okRec.Body.String())
	}

	if loaded, err := config.LoadClient(cfgPath); err != nil || loaded.Server != srvAddr {
		t.Fatalf("expected saved client.json, got err=%v loaded=%+v", err, loaded)
	}

	discReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/disconnect", nil)
	discReq.Header.Set("Origin", "http://127.0.0.1:10882")
	discRec := httptest.NewRecorder()
	h.ServeHTTP(discRec, discReq)
	if discRec.Code != http.StatusOK || mgr.Status().State != "standby" {
		t.Fatalf("expected standby after disconnect, code=%d state=%s", discRec.Code, mgr.Status().State)
	}
}

func TestDashboardHybridSocks5LegsSaveAndReconnect(t *testing.T) {
	srvAddr, token, pin, stopSrv := startInProcessBondServer(t)
	defer stopSrv()

	cfgPath := filepath.Join(t.TempDir(), "client.json")
	mgr := NewClientManager(cfgPath, func() ([]netif.InterfaceInfo, error) {
		return []netif.InterfaceInfo{
			{Name: "Wi-Fi", IPv4: "", Kind: "Wi-Fi", Up: true, AutoEligible: true},
		}, nil
	})
	defer mgr.Shutdown()
	h := NewDashboardHandler(mgr, nil)

	// Invalid via_socks5 address must fail with 400
	badBody, _ := json.Marshal(map[string]any{
		"uri":       config.FormatURI(srvAddr, token, pin),
		"auto_legs": false,
		"socks5_legs": []map[string]any{
			{"name": "BadSocks", "via_socks5": "not-a-hostport"},
		},
	})
	badReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/connect", bytes.NewReader(badBody))
	badReq.Header.Set("Origin", "http://127.0.0.1:10882")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid via_socks5, got %d (%s)", badRec.Code, badRec.Body.String())
	}

	// Valid hybrid connect: physical Wi-Fi + external SOCKS5 tunnel leg with custom server override
	body, _ := json.Marshal(map[string]any{
		"uri":           config.FormatURI(srvAddr, token, pin),
		"auto_legs":     false,
		"legs":          []string{"Wi-Fi"},
		"socks5_legs":   []map[string]any{{"name": "Xray-Mobile", "via_socks5": "127.0.0.1:20802", "server": "127.0.0.1:10550"}},
		"pipes_per_leg": 2,
		"save":          true,
	})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/connect", bytes.NewReader(body))
	req.Header.Set("Origin", "http://127.0.0.1:10882")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("hybrid connect failed: %d %s", rec.Code, rec.Body.String())
	}

	// Verify saved client.json has both physical and SOCKS5 legs
	loaded, err := config.LoadClient(cfgPath)
	if err != nil {
		t.Fatalf("LoadClient: %v", err)
	}
	if len(loaded.Legs) != 2 || loaded.Legs[0].Interface != "Wi-Fi" || loaded.Legs[1].ViaSocks5 != "127.0.0.1:20802" || loaded.Legs[1].Server != "127.0.0.1:10550" {
		t.Fatalf("unexpected saved hybrid legs: %+v", loaded.Legs)
	}

	// Status snapshot must expose socks5_legs and selected_legs even after disconnect
	discReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/disconnect", nil)
	discReq.Header.Set("Origin", "http://127.0.0.1:10882")
	h.ServeHTTP(httptest.NewRecorder(), discReq)

	st := mgr.Status()
	if len(st.Socks5Legs) != 1 || st.Socks5Legs[0].Name != "Xray-Mobile" || st.Socks5Legs[0].ViaSocks5 != "127.0.0.1:20802" {
		t.Fatalf("expected socks5_legs preserved in standby status, got %+v", st.Socks5Legs)
	}
	if len(st.SelectedLegs) != 1 || st.SelectedLegs[0] != "Wi-Fi" {
		t.Fatalf("expected physical selected_legs preserved in standby status, got %+v", st.SelectedLegs)
	}

	// Auto-detect + SOCKS5 hybrid mode must also be accepted
	autoHybridBody, _ := json.Marshal(map[string]any{
		"auto_legs":     true,
		"socks5_legs":   []map[string]any{{"name": "SSH-Tunnel", "via_socks5": "127.0.0.1:10808"}},
		"pipes_per_leg": 2,
	})
	ahReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/connect", bytes.NewReader(autoHybridBody))
	ahReq.Header.Set("Origin", "http://127.0.0.1:10882")
	ahRec := httptest.NewRecorder()
	h.ServeHTTP(ahRec, ahReq)
	if ahRec.Code != http.StatusOK {
		t.Fatalf("auto+socks5 hybrid connect failed: %d %s", ahRec.Code, ahRec.Body.String())
	}
	if got := mgr.Status().Socks5Legs; len(got) != 1 || got[0].Name != "SSH-Tunnel" {
		t.Fatalf("expected SSH-Tunnel in auto+socks5 status, got %+v", got)
	}
}

func TestDashboardSaveAndProbeSocks5(t *testing.T) {
	srvAddr, token, pin, stopSrv := startInProcessBondServer(t)
	defer stopSrv()

	cfgPath := filepath.Join(t.TempDir(), "client.json")
	mgr := NewClientManager(cfgPath, nil)
	defer mgr.Shutdown()
	h := NewDashboardHandler(mgr, nil)

	// Save settings while in standby without connecting.
	saveBody, _ := json.Marshal(map[string]any{
		"uri":       config.FormatURI(srvAddr, token, pin),
		"auto_legs": false,
		"legs":      []string{"Wi-Fi"},
		"socks5_legs": []map[string]any{
			{"name": "Xray-Mobile", "via_socks5": "127.0.0.1:20802", "server": "127.0.0.1:10550", "disabled": true},
		},
		"pipes_per_leg": 6,
	})
	saveReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/save", bytes.NewReader(saveBody))
	saveReq.Header.Set("Origin", "http://127.0.0.1:10882")
	saveRec := httptest.NewRecorder()
	h.ServeHTTP(saveRec, saveReq)
	if saveRec.Code != http.StatusOK {
		t.Fatalf("/api/save failed: %d %s", saveRec.Code, saveRec.Body.String())
	}

	// Must remain in standby while preserving saved config in both status and client.json.
	st := mgr.Status()
	if st.State != "standby" || !st.HasSavedConfig || st.PipesPerLeg != 6 || len(st.SelectedLegs) != 1 || st.SelectedLegs[0] != "Wi-Fi" {
		t.Fatalf("unexpected standby status after /api/save: %+v", st)
	}
	if len(st.Socks5Legs) != 1 || !st.Socks5Legs[0].Disabled || st.Socks5Legs[0].Name != "Xray-Mobile" {
		t.Fatalf("expected disabled SOCKS5 leg preserved after /api/save, got %+v", st.Socks5Legs)
	}
	loaded, err := config.LoadClient(cfgPath)
	if err != nil {
		t.Fatalf("LoadClient after /api/save: %v", err)
	}
	if len(loaded.Legs) != 2 || !loaded.Legs[1].Disabled || loaded.PipesPerLeg != 6 {
		t.Fatalf("unexpected saved client.json after /api/save: %+v", loaded)
	}

	// Cross-origin /api/save must be rejected.
	badSaveReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/save", bytes.NewReader(saveBody))
	badSaveReq.Header.Set("Origin", "https://evil.example")
	badSaveRec := httptest.NewRecorder()
	h.ServeHTTP(badSaveRec, badSaveReq)
	if badSaveRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin /api/save, got %d", badSaveRec.Code)
	}

	// Reject connect/save when auto_legs=false and only disabled SOCKS5 legs exist.
	noEnabledBody, _ := json.Marshal(map[string]any{
		"auto_legs": false,
		"legs":      []string{},
		"socks5_legs": []map[string]any{
			{"name": "OnlyDisabled", "via_socks5": "127.0.0.1:20802", "disabled": true},
		},
	})
	noEnabledReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/connect", bytes.NewReader(noEnabledBody))
	noEnabledReq.Header.Set("Origin", "http://127.0.0.1:10882")
	noEnabledRec := httptest.NewRecorder()
	h.ServeHTTP(noEnabledRec, noEnabledReq)
	if noEnabledRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when all legs are disabled and auto_legs=false, got %d %s", noEnabledRec.Code, noEnabledRec.Body.String())
	}

	// /api/probe-socks5: test listening port, closed port, invalid addr, and non-loopback rejection.
	openLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("openLn: %v", err)
	}
	defer openLn.Close()
	go func() {
		for {
			c, err := openLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("closedLn: %v", err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	probeBody, _ := json.Marshal(map[string]any{
		"addresses": []string{openLn.Addr().String(), closedAddr, "bad-addr", "8.8.8.8:53"},
	})
	probeReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/probe-socks5", bytes.NewReader(probeBody))
	probeReq.Header.Set("Origin", "http://127.0.0.1:10882")
	probeRec := httptest.NewRecorder()
	h.ServeHTTP(probeRec, probeReq)
	if probeRec.Code != http.StatusOK {
		t.Fatalf("/api/probe-socks5 failed: %d %s", probeRec.Code, probeRec.Body.String())
	}
	var probeResp struct {
		Results map[string]probeSocks5Result `json:"results"`
	}
	if err := json.Unmarshal(probeRec.Body.Bytes(), &probeResp); err != nil {
		t.Fatalf("unmarshal probe resp: %v", err)
	}
	if !probeResp.Results[openLn.Addr().String()].Reachable {
		t.Fatalf("expected open local port to be reachable: %+v", probeResp.Results)
	}
	if probeResp.Results[closedAddr].Reachable {
		t.Fatalf("expected closed local port to be unreachable: %+v", probeResp.Results)
	}
	if probeResp.Results["bad-addr"].Error != "invalid host:port" {
		t.Fatalf("expected invalid host:port error for bad-addr: %+v", probeResp.Results["bad-addr"])
	}
	if probeResp.Results["8.8.8.8:53"].Reachable || !strings.Contains(probeResp.Results["8.8.8.8:53"].Error, "loopback") {
		t.Fatalf("expected non-loopback address to be refused: %+v", probeResp.Results["8.8.8.8:53"])
	}

	// Cross-origin /api/probe-socks5 must be rejected.
	badProbeReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10882/api/probe-socks5", bytes.NewReader(probeBody))
	badProbeReq.Header.Set("Origin", "https://evil.example")
	badProbeRec := httptest.NewRecorder()
	h.ServeHTTP(badProbeRec, badProbeReq)
	if badProbeRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin /api/probe-socks5, got %d", badProbeRec.Code)
	}
}
