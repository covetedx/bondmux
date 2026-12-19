package main

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/covetedx/bondmux/internal/config"
	"github.com/covetedx/bondmux/internal/netif"
)

func TestAutoHotPlugSupervisor(t *testing.T) {
	srvAddr, token, pin, stopSrv := startInProcessBondServer(t)
	defer stopSrv()

	var mu sync.Mutex

	discovered := []netif.InterfaceInfo{
		{Name: "Wi-Fi", IPv4: "", Kind: "Wi-Fi", Up: true, AutoEligible: true},
	}

	discoverFn := func() ([]netif.InterfaceInfo, error) {
		mu.Lock()
		defer mu.Unlock()
		cp := make([]netif.InterfaceInfo, len(discovered))
		copy(cp, discovered)
		return cp, nil
	}

	mgr := NewClientManager("", discoverFn)
	mgr.hotPlugInterval = 80 * time.Millisecond
	defer mgr.Shutdown()

	cfg := &config.ClientConfig{
		Server:      srvAddr,
		Token:       token,
		PinSHA256:   pin,
		AutoLegs:    true,
		PipesPerLeg: 2,
	}
	if err := mgr.Connect(cfg); err != nil {
		t.Fatalf("Connect auto: %v", err)
	}

	waitForPipes := func(want int) bool {
		dl := time.Now().Add(2 * time.Second)
		for time.Now().Before(dl) {
			if mgr.Status().TotalPipes == want {
				return true
			}
			time.Sleep(25 * time.Millisecond)
		}
		return false
	}

	if !waitForPipes(2) {
		t.Fatalf("expected 2 pipes from initial Wi-Fi leg, got %+v", mgr.Status())
	}

	mu.Lock()
	discovered = append(discovered, netif.InterfaceInfo{Name: "USB0", IPv4: "", Kind: "USB Mobile", Up: true, AutoEligible: true})
	mu.Unlock()

	if !waitForPipes(4) {
		t.Fatalf("expected 4 pipes after USB0 hot-plug, got %+v", mgr.Status())
	}

	mu.Lock()
	discovered = discovered[:1]
	mu.Unlock()

	if !waitForPipes(2) {
		t.Fatalf("expected 2 pipes after USB0 unplug, got %+v", mgr.Status())
	}

	mgr.Disconnect()
	missingCfg := &config.ClientConfig{
		Server:    srvAddr,
		Token:     token,
		PinSHA256: pin,
		Legs:      []config.LegConfig{{Name: "MissingUSB", Interface: "NoSuchInterface99", Pipes: 1}},
	}
	if err := mgr.Connect(missingCfg); err != nil {
		t.Fatalf("Connect with temporarily absent named interface must not fail fast: %v", err)
	}
	if mgr.Status().State != "connecting" {
		t.Fatalf("expected state=connecting while waiting for absent interface, got %q", mgr.Status().State)
	}
}

func TestAutoLegsPreservesStaticSocks5LegsOnHotPlug(t *testing.T) {
	srvAddr, token, pin, stopSrv := startInProcessBondServer(t)
	defer stopSrv()

	discovered := []netif.InterfaceInfo{
		{Name: "Wi-Fi", IPv4: "", Kind: "Wi-Fi", Up: true, AutoEligible: true},
	}
	mgr := NewClientManager("", func() ([]netif.InterfaceInfo, error) {
		return discovered, nil
	})
	mgr.hotPlugInterval = 60 * time.Millisecond
	defer mgr.Shutdown()

	cfg := &config.ClientConfig{
		Server:      srvAddr,
		Token:       token,
		PinSHA256:   pin,
		AutoLegs:    true,
		PipesPerLeg: 1,
		Legs: []config.LegConfig{
			{Name: "Tunnel-SOCKS5", ViaSocks5: "127.0.0.1:20802", Server: "127.0.0.1:10550", Pipes: 1},
		},
	}
	if err := mgr.Connect(cfg); err != nil {
		t.Fatalf("Connect auto+socks5: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	mgr.mu.Lock()
	_, hasSocks := mgr.legs["Tunnel-SOCKS5"]
	_, hasWifi := mgr.legs["Wi-Fi"]
	mgr.mu.Unlock()
	if !hasSocks || !hasWifi {
		t.Fatalf("expected both auto Wi-Fi and static Tunnel-SOCKS5 legs to remain active after hot-plug ticks (wifi=%v socks=%v)", hasWifi, hasSocks)
	}
}

func TestDisabledSocks5LegSkippedAndPerLegErrors(t *testing.T) {
	srvAddr, token, pin, stopSrv := startInProcessBondServer(t)
	defer stopSrv()

	// Pick an immediately closed local port for the unreachable SOCKS5 leg.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	mgr := NewClientManager("", func() ([]netif.InterfaceInfo, error) {
		return []netif.InterfaceInfo{
			{Name: "Direct-OK", IPv4: "", Kind: "Wi-Fi", Up: true, AutoEligible: true},
		}, nil
	})
	defer mgr.Shutdown()

	cfg := &config.ClientConfig{
		Server:      srvAddr,
		Token:       token,
		PinSHA256:   pin,
		AutoLegs:    true,
		PipesPerLeg: 1,
		Legs: []config.LegConfig{
			{Name: "Broken-SOCKS5", ViaSocks5: closedAddr, Pipes: 1, Disabled: false},
			{Name: "Paused-SOCKS5", ViaSocks5: closedAddr, Pipes: 1, Disabled: true},
		},
	}
	if err := mgr.Connect(cfg); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	dl := time.Now().Add(3 * time.Second)
	var snap StatusSnapshot
	for time.Now().Before(dl) {
		snap = mgr.Status()
		var okUp, brokenErr bool
		for _, l := range snap.Legs {
			if l.LegName == "Direct-OK" && l.ActivePipes == 1 && l.LastError == "" {
				okUp = true
			}
			if l.LegName == "Broken-SOCKS5" && l.ActivePipes == 0 && l.LastError != "" && l.ViaSocks5 == closedAddr {
				brokenErr = true
			}
		}
		if okUp && brokenErr {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	mgr.mu.Lock()
	_, hasPaused := mgr.legs["Paused-SOCKS5"]
	mgr.mu.Unlock()
	if hasPaused {
		t.Fatalf("disabled SOCKS5 leg must not be started in mgr.legs")
	}
	if len(snap.Socks5Legs) != 2 || !snap.Socks5Legs[1].Disabled {
		t.Fatalf("expected both SOCKS5 legs (including disabled) preserved in status, got %+v", snap.Socks5Legs)
	}

	var foundDirect, foundBroken bool
	for _, l := range snap.Legs {
		switch l.LegName {
		case "Direct-OK":
			foundDirect = l.ActivePipes == 1 && l.LastError == ""
		case "Broken-SOCKS5":
			foundBroken = l.ActivePipes == 0 && l.LastError != ""
		case "Paused-SOCKS5":
			t.Fatalf("disabled leg should not appear in active Legs status: %+v", l)
		}
	}
	if !foundDirect || !foundBroken {
		t.Fatalf("expected independent per-leg status (direct=%v broken=%v), got legs=%+v", foundDirect, foundBroken, snap.Legs)
	}
}
