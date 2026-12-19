package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"log"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/covetedx/bondmux/internal/config"
	"github.com/covetedx/bondmux/internal/mux"
	"github.com/covetedx/bondmux/internal/netif"
	"github.com/covetedx/bondmux/internal/proto"
)

var Version = "1.2.0"

type LegStatus struct {
	LegName     string  `json:"leg_name"`
	ViaSocks5   string  `json:"via_socks5,omitempty"`
	ActivePipes int     `json:"active_pipes"`
	TargetPipes int     `json:"target_pipes,omitempty"`
	AvgRttMs    float64 `json:"avg_rtt_ms"`
	MinRttMs    float64 `json:"min_rtt_ms"`
	TxBytes     uint64  `json:"tx_bytes"`
	RxBytes     uint64  `json:"rx_bytes"`
	TxMbps      float64 `json:"tx_mbps"`
	RxMbps      float64 `json:"rx_mbps"`
	LastError   string  `json:"last_error,omitempty"`
}

type StatusSnapshot struct {
	Version              string      `json:"version"`
	State                string      `json:"state"`
	Connected            bool        `json:"connected"`
	UptimeSec            int64       `json:"uptime_sec"`
	Server               string      `json:"server"`
	AutoLegs             bool               `json:"auto_legs"`
	SelectedLegs         []string           `json:"selected_legs"`
	Socks5Legs           []config.LegConfig `json:"socks5_legs"`
	PipesPerLeg          int                `json:"pipes_per_leg"`
	Socks5Listen         string      `json:"socks5_listen"`
	HttpListen           string      `json:"http_listen"`
	StatsListen          string      `json:"stats_listen"`
	HasSavedConfig       bool        `json:"has_saved_config"`
	SystemProxySupported bool        `json:"system_proxy_supported"`
	SystemProxyEnabled   bool        `json:"system_proxy_enabled"`
	ActiveStreams        int         `json:"active_streams"`
	TotalPipes           int         `json:"total_pipes"`
	TotalTxMbps          float64     `json:"total_tx_mbps"`
	TotalRxMbps          float64     `json:"total_rx_mbps"`
	Legs                 []LegStatus `json:"legs"`
	LastError            string      `json:"last_error,omitempty"`
}

type activeLeg struct {
	cfg    config.LegConfig
	cancel context.CancelFunc
}

type ClientManager struct {
	mu              sync.Mutex
	configPath      string
	discoverFn      func() ([]netif.InterfaceInfo, error)
	hotPlugInterval time.Duration

	cfg          *config.ClientConfig
	sess         *mux.Session
	sessionID    [16]byte
	runCancel    context.CancelFunc
	startedAt    time.Time
	legs         map[string]*activeLeg
	legErrors    map[string]string
	lastError    string
	socks5Listen string
	httpListen   string
	statsListen  string
	sysProxy     *SystemProxyController
	rateMu       sync.Mutex
	prevTx       map[string]uint64
	prevRx       map[string]uint64
	prevSampleAt time.Time
	cachedTxMbps map[string]float64
	cachedRxMbps map[string]float64
}

func NewClientManager(cfgPath string, discoverFn func() ([]netif.InterfaceInfo, error)) *ClientManager {
	if discoverFn == nil {
		discoverFn = netif.DiscoverAuto
	}
	return &ClientManager{
		configPath:      cfgPath,
		discoverFn:      discoverFn,
		hotPlugInterval: 5 * time.Second,
		legs:            make(map[string]*activeLeg),
		legErrors:       make(map[string]string),
		socks5Listen:    config.DefaultSocks5Listen,
		httpListen:      config.DefaultHTTPListen,
		statsListen:     config.DefaultStatsListen,
		sysProxy:        NewSystemProxyController(),
		prevTx:          make(map[string]uint64),
		prevRx:          make(map[string]uint64),
		cachedTxMbps:    make(map[string]float64),
		cachedRxMbps:    make(map[string]float64),
	}
}

func (m *ClientManager) SetProxyAddrs(socks5, httpAddr string) {
	m.mu.Lock()
	if socks5 != "" {
		m.socks5Listen = socks5
	}
	if httpAddr != "" {
		m.httpListen = httpAddr
	}
	m.mu.Unlock()
}

func (m *ClientManager) SetStatsAddr(statsAddr string) {
	m.mu.Lock()
	if statsAddr != "" {
		m.statsListen = statsAddr
	}
	m.mu.Unlock()
}

func (m *ClientManager) LastConfig() *config.ClientConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg == nil {
		return nil
	}
	cp := *m.cfg
	cp.Legs = append([]config.LegConfig(nil), m.cfg.Legs...)
	return &cp
}

func (m *ClientManager) ConfigPath() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.configPath
}

func (m *ClientManager) Session() *mux.Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sess
}

func (m *ClientManager) SaveConfig(cfg *config.ClientConfig, persist bool) error {
	if err := config.ValidateClient(cfg); err != nil {
		return err
	}
	cp := *cfg
	cp.Legs = append([]config.LegConfig(nil), cfg.Legs...)

	m.mu.Lock()
	m.cfg = &cp
	cfgPath := m.configPath
	m.mu.Unlock()

	if persist && cfgPath != "" {
		return config.SaveClient(cfgPath, &cp)
	}
	return nil
}

func (m *ClientManager) Connect(cfg *config.ClientConfig) error {
	if err := config.ValidateClient(cfg); err != nil {
		return err
	}
	tlsCfg, err := proto.ClientTLSConfig(cfg.PinSHA256, cfg.InsecureSkipPin)
	if err != nil {
		return err
	}

	m.Disconnect()

	m.mu.Lock()
	cp := *cfg
	cp.Legs = append([]config.LegConfig(nil), cfg.Legs...)
	m.cfg = &cp
	_, _ = rand.Read(m.sessionID[:])
	m.sess = mux.NewSession(m.sessionID, true, nil)
	m.startedAt = time.Now()
	m.lastError = ""
	m.legs = make(map[string]*activeLeg)
	m.legErrors = make(map[string]string)

	runCtx, runCancel := context.WithCancel(context.Background())
	m.runCancel = runCancel
	sess := m.sess
	sid := m.sessionID
	autoMode := cp.AutoLegs
	staticLegs := cp.Legs
	m.mu.Unlock()

	m.rateMu.Lock()
	m.prevTx = make(map[string]uint64)
	m.prevRx = make(map[string]uint64)
	m.cachedTxMbps = make(map[string]float64)
	m.cachedRxMbps = make(map[string]float64)
	m.prevSampleAt = time.Now()
	m.rateMu.Unlock()

	if autoMode {
		for _, leg := range staticLegs {
			if leg.Disabled {
				continue
			}
			if leg.ViaSocks5 != "" {
				m.startLegLockedOrSpawn(runCtx, sess, &cp, tlsCfg, sid, leg)
			}
		}
		m.syncAutoLegs(runCtx, sess, &cp, tlsCfg, sid)
		go m.watchAutoLegs(runCtx, sess, &cp, tlsCfg, sid)
	} else {
		for _, leg := range staticLegs {
			if leg.Disabled {
				continue
			}
			m.startLegLockedOrSpawn(runCtx, sess, &cp, tlsCfg, sid, leg)
		}
	}
	return nil
}

func (m *ClientManager) startLegLockedOrSpawn(parent context.Context, sess *mux.Session, cfg *config.ClientConfig, tlsCfg *tls.Config, sid [16]byte, leg config.LegConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sess != sess {
		return
	}
	if _, exists := m.legs[leg.Name]; exists {
		return
	}
	legCtx, cancel := context.WithCancel(parent)
	m.legs[leg.Name] = &activeLeg{cfg: leg, cancel: cancel}

	pipes := leg.Pipes
	if pipes <= 0 {
		pipes = cfg.PipesPerLeg
	}
	if pipes <= 0 {
		pipes = config.DefaultPipesPerLeg
	}
	for i := 1; i <= pipes; i++ {
		go m.maintainPipeWorker(legCtx, sess, cfg, tlsCfg, sid, leg, i)
	}
}

func (m *ClientManager) syncAutoLegs(parent context.Context, sess *mux.Session, cfg *config.ClientConfig, tlsCfg *tls.Config, sid [16]byte) {
	ifaces, err := m.discoverFn()
	if err != nil {
		m.setLastError(fmt.Sprintf("interface scan error: %v", err))
		return
	}

	seen := make(map[string]netif.InterfaceInfo, len(ifaces))
	for _, info := range ifaces {
		if !info.AutoEligible {
			continue
		}
		seen[info.Name] = info
	}

	m.mu.Lock()
	if m.sess != sess {
		m.mu.Unlock()
		return
	}

	for name, al := range m.legs {
		if al.cfg.ViaSocks5 != "" {
			continue
		}
		info, ok := seen[name]
		if !ok || (al.cfg.LocalIP != "" && info.IPv4 != "" && al.cfg.LocalIP != info.IPv4) {
			log.Printf("Auto-leg removed/changed: %s", name)
			al.cancel()
			delete(m.legs, name)
			delete(m.legErrors, name)
		}
	}

	var toStart []config.LegConfig
	for name, info := range seen {
		if _, exists := m.legs[name]; exists {
			continue
		}
		leg := config.LegConfig{
			Name:  info.Name,
			Pipes: cfg.PipesPerLeg,
		}
		if info.IPv4 != "" {
			leg.Interface = info.Name
			leg.LocalIP = info.IPv4
		}
		toStart = append(toStart, leg)
	}
	m.mu.Unlock()

	for _, leg := range toStart {
		log.Printf("Auto-leg discovered: %s (%s)", leg.Name, leg.LocalIP)
		m.startLegLockedOrSpawn(parent, sess, cfg, tlsCfg, sid, leg)
	}
}

func (m *ClientManager) watchAutoLegs(parent context.Context, sess *mux.Session, cfg *config.ClientConfig, tlsCfg *tls.Config, sid [16]byte) {
	interval := m.hotPlugInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-parent.Done():
			return
		case <-t.C:
			m.syncAutoLegs(parent, sess, cfg, tlsCfg, sid)
		}
	}
}

func (m *ClientManager) setLastError(msg string) {
	m.mu.Lock()
	m.lastError = msg
	m.mu.Unlock()
}

func (m *ClientManager) setLegError(legName, msg string) {
	m.mu.Lock()
	if msg == "" {
		delete(m.legErrors, legName)
		if len(m.legErrors) == 0 {
			m.lastError = ""
		}
	} else {
		m.legErrors[legName] = msg
		m.lastError = fmt.Sprintf("%s: %s", legName, msg)
	}
	m.mu.Unlock()
}

func (m *ClientManager) maintainPipeWorker(ctx context.Context, sess *mux.Session, cfg *config.ClientConfig, tlsCfg *tls.Config, sid [16]byte, leg config.LegConfig, idx int) {
	label := fmt.Sprintf("%s#%d", leg.Name, idx)
	targetServer := cfg.Server
	if leg.Server != "" {
		targetServer = leg.Server
	}

	sleepCtx := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}

	var loggedWait bool
	for {
		if ctx.Err() != nil {
			return
		}

		dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
		rawConn, err := proto.Dial(dialCtx, proto.DialOptions{
			SocksAddr:     leg.ViaSocks5,
			InterfaceName: leg.Interface,
			LocalBindIP:   leg.LocalIP,
			TargetAddr:    targetServer,
			Timeout:       10 * time.Second,
		})
		dialCancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if !loggedWait && idx == 1 {
				log.Printf("[%s] Waiting for link/server (%v); retrying in background...", leg.Name, err)
				loggedWait = true
			}
			m.setLegError(leg.Name, err.Error())
			if !sleepCtx(3 * time.Second) {
				return
			}
			continue
		}

		tlsConn := tls.Client(rawConn, tlsCfg.Clone())
		_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = tlsConn.Close()
			if ctx.Err() != nil {
				return
			}
			m.setLegError(leg.Name, "TLS: "+err.Error())
			if !sleepCtx(3 * time.Second) {
				return
			}
			continue
		}
		_ = tlsConn.SetDeadline(time.Time{})

		if err := proto.ClientHandshake(tlsConn, cfg.Token, sid, leg.Name, label); err != nil {
			_ = tlsConn.Close()
			if ctx.Err() != nil {
				return
			}
			log.Printf("[%s] Handshake error: %v", label, err)
			m.setLegError(leg.Name, "auth: "+err.Error())
			if !sleepCtx(4 * time.Second) {
				return
			}
			continue
		}

		loggedWait = false
		m.setLegError(leg.Name, "")

		p := sess.AddPipe(tlsConn, leg.Name, label)
		if p == nil {
			return
		}

		doneWait := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				p.Close()
			case <-doneWait:
			}
		}()
		p.WaitClosed()
		close(doneWait)

		if !sleepCtx(1500 * time.Millisecond) {
			return
		}
	}
}

func (m *ClientManager) Disconnect() {
	m.mu.Lock()
	cancel := m.runCancel
	sess := m.sess
	m.runCancel = nil
	m.sess = nil
	m.legs = make(map[string]*activeLeg)
	m.legErrors = make(map[string]string)
	m.startedAt = time.Time{}
	m.lastError = ""
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if sess != nil {
		sess.Close()
	}
	if m.sysProxy.Enabled() {
		_ = m.sysProxy.Restore()
	}
}

func (m *ClientManager) Shutdown() {
	m.Disconnect()
	_ = m.sysProxy.Restore()
}

func (m *ClientManager) SetSystemProxy(enabled bool) error {
	m.mu.Lock()
	httpAddr := m.httpListen
	m.mu.Unlock()
	if enabled {
		return m.sysProxy.Enable(httpAddr)
	}
	return m.sysProxy.Restore()
}

func (m *ClientManager) UpdateSavedSystemProxy(enabled bool) {
	m.mu.Lock()
	var cp *config.ClientConfig
	cfgPath := m.configPath
	if m.cfg != nil {
		m.cfg.SystemProxy = enabled
		c := *m.cfg
		c.Legs = append([]config.LegConfig(nil), m.cfg.Legs...)
		cp = &c
	}
	m.mu.Unlock()

	if cp != nil && cfgPath != "" {
		if _, err := os.Stat(cfgPath); err == nil {
			_ = config.SaveClient(cfgPath, cp)
		}
	}
}

func (m *ClientManager) RawLegStats() []mux.LegStats {
	m.mu.Lock()
	sess := m.sess
	m.mu.Unlock()
	if sess == nil {
		return []mux.LegStats{}
	}
	return sess.SnapshotStats()
}

func (m *ClientManager) Status() StatusSnapshot {
	m.mu.Lock()
	sess := m.sess
	cfg := m.cfg
	started := m.startedAt
	lastErr := m.lastError
	socks5 := m.socks5Listen
	httpAddr := m.httpListen
	statsAddr := m.statsListen
	selected := make([]string, 0, len(m.legs))
	socks5Legs := make([]config.LegConfig, 0)
	if cfg != nil {
		for _, l := range cfg.Legs {
			if l.ViaSocks5 != "" {
				socks5Legs = append(socks5Legs, l)
			} else if !cfg.AutoLegs && !l.Disabled {
				if l.Interface != "" {
					selected = append(selected, l.Interface)
				} else if l.LocalIP != "" {
					selected = append(selected, l.LocalIP)
				} else if l.Name != "" {
					selected = append(selected, l.Name)
				}
			}
		}
	}
	if len(selected) == 0 {
		for name, al := range m.legs {
			if al.cfg.ViaSocks5 == "" {
				selected = append(selected, name)
			}
		}
	}
	activeLegCfgs := make(map[string]config.LegConfig, len(m.legs))
	for name, al := range m.legs {
		activeLegCfgs[name] = al.cfg
	}
	legErrs := make(map[string]string, len(m.legErrors))
	for name, msg := range m.legErrors {
		legErrs[name] = msg
	}
	m.mu.Unlock()

	snap := StatusSnapshot{
		Version:              Version,
		State:                "standby",
		Connected:            false,
		Socks5Listen:         socks5,
		HttpListen:           httpAddr,
		StatsListen:          statsAddr,
		HasSavedConfig:       cfg != nil && cfg.Server != "" && cfg.Token != "",
		PipesPerLeg:          config.DefaultPipesPerLeg,
		AutoLegs:             true,
		SelectedLegs:         selected,
		Socks5Legs:           socks5Legs,
		SystemProxySupported: m.sysProxy.Supported(),
		SystemProxyEnabled:   m.sysProxy.Enabled(),
		LastError:            lastErr,
		Legs:                 []LegStatus{},
	}

	if cfg != nil {
		snap.Server = cfg.Server
		snap.AutoLegs = cfg.AutoLegs
		snap.PipesPerLeg = cfg.PipesPerLeg
	}
	if sess == nil {
		return snap
	}

	if !started.IsZero() {
		snap.UptimeSec = int64(time.Since(started).Seconds())
	}
	snap.TotalPipes = sess.ActivePipeCount()
	snap.ActiveStreams = sess.ActiveStreamCount()
	if snap.TotalPipes > 0 {
		snap.State = "connected"
		snap.Connected = true
	} else {
		snap.State = "connecting"
	}

	rawLegs := sess.SnapshotStats()
	now := time.Now()

	m.rateMu.Lock()
	dt := now.Sub(m.prevSampleAt).Seconds()
	updateRates := dt >= 0.45
	if updateRates {
		m.prevSampleAt = now
	}
	var totTx, totRx float64
	byName := make(map[string]LegStatus, len(rawLegs)+len(activeLegCfgs))
	for _, st := range rawLegs {
		txMbps := m.cachedTxMbps[st.LegName]
		rxMbps := m.cachedRxMbps[st.LegName]
		if updateRates {
			var dTx, dRx uint64
			if st.TxBytes >= m.prevTx[st.LegName] {
				dTx = st.TxBytes - m.prevTx[st.LegName]
			}
			if st.RxBytes >= m.prevRx[st.LegName] {
				dRx = st.RxBytes - m.prevRx[st.LegName]
			}
			m.prevTx[st.LegName] = st.TxBytes
			m.prevRx[st.LegName] = st.RxBytes
			txMbps = float64(dTx*8) / (dt * 1e6)
			rxMbps = float64(dRx*8) / (dt * 1e6)
			m.cachedTxMbps[st.LegName] = txMbps
			m.cachedRxMbps[st.LegName] = rxMbps
		}
		totTx += txMbps
		totRx += rxMbps
		ls := LegStatus{
			LegName:     st.LegName,
			ActivePipes: st.ActivePipes,
			AvgRttMs:    st.AvgRttMs,
			MinRttMs:    st.MinRttMs,
			TxBytes:     st.TxBytes,
			RxBytes:     st.RxBytes,
			TxMbps:      txMbps,
			RxMbps:      rxMbps,
		}
		if alCfg, ok := activeLegCfgs[st.LegName]; ok {
			ls.ViaSocks5 = alCfg.ViaSocks5
			ls.TargetPipes = alCfg.Pipes
		}
		if ls.TargetPipes <= 0 {
			ls.TargetPipes = snap.PipesPerLeg
		}
		if msg := legErrs[st.LegName]; msg != "" && ls.ActivePipes == 0 {
			ls.LastError = msg
		}
		byName[st.LegName] = ls
	}
	m.rateMu.Unlock()

	for name, alCfg := range activeLegCfgs {
		if _, exists := byName[name]; exists {
			continue
		}
		target := alCfg.Pipes
		if target <= 0 {
			target = snap.PipesPerLeg
		}
		byName[name] = LegStatus{
			LegName:     name,
			ViaSocks5:   alCfg.ViaSocks5,
			ActivePipes: 0,
			TargetPipes: target,
			LastError:   legErrs[name],
		}
	}

	outLegs := make([]LegStatus, 0, len(byName))
	for _, ls := range byName {
		outLegs = append(outLegs, ls)
	}
	sort.Slice(outLegs, func(i, j int) bool {
		return outLegs[i].LegName < outLegs[j].LegName
	})

	snap.TotalTxMbps = totTx
	snap.TotalRxMbps = totRx
	snap.Legs = outLegs
	return snap
}
