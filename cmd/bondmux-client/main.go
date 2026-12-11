package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/covetedx/bondmux/internal/config"
	"github.com/covetedx/bondmux/internal/netif"
)

func dashboardBrowserURL(listenAddr string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return "http://" + listenAddr + "/"
	}
	h := strings.Trim(host, "[]")
	if h == "" || h == "0.0.0.0" || h == "::" {
		h = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(h, port) + "/"
}

func main() {
	cfgPath := flag.String("config", "client.json", "Path to client.json")
	uriFlag := flag.String("uri", "", "Server connection URI (bondmux://...); falls back to BONDMUX_URI")
	autoFlag := flag.Bool("auto", false, "Auto-detect active physical network adapters (hot-plug enabled)")
	legsFlag := flag.String("legs", "", "Comma-separated interface names or IPv4 addresses (e.g. Wi-Fi,Ethernet)")
	pipesFlag := flag.Int("pipes", 0, "Parallel TCP pipes per leg (default 4)")
	socksFlag := flag.String("socks5", "", "Local SOCKS5 listen address (default 127.0.0.1:10880)")
	httpFlag := flag.String("http", "", "Local HTTP/HTTPS proxy listen address (default 127.0.0.1:10881)")
	statsFlag := flag.String("stats", "", "Local Web Dashboard & stats listen address (default 127.0.0.1:10882)")
	sysProxyFlag := flag.Bool("system-proxy", false, "Windows: automatically enable and restore system proxy")
	noOpenFlag := flag.Bool("no-open", false, "Do not auto-open browser when starting in interactive standby mode")
	listIfacesFlag := flag.Bool("list-interfaces", false, "List detected network interfaces and exit")
	quietFlag := flag.Bool("quiet", false, "Disable 1-second console speed meter")
	showVer := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVer {
		fmt.Printf("bondmux-client %s\n", Version)
		return
	}

	if *listIfacesFlag {
		ifaces, err := netif.List()
		if err != nil {
			log.Fatalf("Failed to list interfaces: %v", err)
		}
		fmt.Printf("%-28s %-16s %-12s %-6s %s\n", "INTERFACE", "IPv4", "KIND", "UP", "AUTO")
		for _, info := range ifaces {
			ip := info.IPv4
			if ip == "" {
				ip = "-"
			}
			autoStr := "no"
			if info.AutoEligible {
				autoStr = "yes"
			}
			fmt.Printf("%-28s %-16s %-12s %-6v %s\n", info.Name, ip, info.Kind, info.Up, autoStr)
		}
		return
	}

	visited := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	uri := strings.TrimSpace(*uriFlag)
	if uri == "" {
		uri = strings.TrimSpace(os.Getenv("BONDMUX_URI"))
	}

	cfg, standby, err := config.BuildClientConfig(config.CLIOverrides{
		ConfigPath:          *cfgPath,
		ConfigExplicit:      visited["config"],
		URI:                 uri,
		AutoLegs:            *autoFlag,
		AutoExplicit:        visited["auto"],
		LegsCSV:             *legsFlag,
		PipesPerLeg:         *pipesFlag,
		Socks5Listen:        *socksFlag,
		HttpListen:          *httpFlag,
		StatsListen:         *statsFlag,
		SystemProxy:         *sysProxyFlag,
		SystemProxyExplicit: visited["system-proxy"],
	})
	if err != nil {
		log.Fatalf("Config error: %v", err)
	}

	mgr := NewClientManager(*cfgPath, netif.DiscoverAuto)
	mgr.SetProxyAddrs(cfg.Socks5Listen, cfg.HttpListen)
	mgr.SetStatsAddr(cfg.StatsListen)

	var socksLn, httpLn interface{ Close() error }
	if cfg.Socks5Listen != "" {
		ln, err := serveSocks5(cfg.Socks5Listen, mgr.Session)
		if err != nil {
			log.Fatalf("SOCKS5 listen error (%s): %v", cfg.Socks5Listen, err)
		}
		socksLn = ln
		log.Printf("Bonded SOCKS5 proxy listening on %s", cfg.Socks5Listen)
	}
	if cfg.HttpListen != "" {
		ln, err := serveHTTPProxy(cfg.HttpListen, mgr.Session)
		if err != nil {
			log.Fatalf("HTTP proxy listen error (%s): %v", cfg.HttpListen, err)
		}
		httpLn = ln
		log.Printf("Bonded HTTP/HTTPS proxy listening on %s", cfg.HttpListen)
	}

	var dashSrv *http.Server
	var dashURL string
	if cfg.StatsListen != "" {
		dashLn, err := net.Listen("tcp", cfg.StatsListen)
		if err != nil {
			log.Fatalf("Web Dashboard listen error (%s): %v", cfg.StatsListen, err)
		}
		dashURL = dashboardBrowserURL(dashLn.Addr().String())
		dashSrv = &http.Server{
			Handler:           NewDashboardHandler(mgr, netif.List),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if err := dashSrv.Serve(dashLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("Web Dashboard error (%s): %v", cfg.StatsListen, err)
			}
		}()
		log.Printf("Web Control Panel available at %s", dashURL)
	}

	if standby {
		log.Printf("No client.json or -uri supplied; running in interactive standby mode.")
		if !*noOpenFlag && dashURL != "" {
			openBrowserURL(dashURL)
		}
	} else {
		if err := mgr.Connect(cfg); err != nil {
			log.Fatalf("Connect error: %v", err)
		}
		if *sysProxyFlag || cfg.SystemProxy {
			if err := mgr.SetSystemProxy(true); err != nil {
				log.Printf("System proxy notice: %v", err)
			} else {
				log.Printf("Windows System Proxy enabled (%s); will restore automatically on exit.", cfg.HttpListen)
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			fmt.Println()
			log.Printf("Shutting down BondMux Client...")
			mgr.Shutdown()
			if socksLn != nil {
				_ = socksLn.Close()
			}
			if httpLn != nil {
				_ = httpLn.Close()
			}
			if dashSrv != nil {
				shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = dashSrv.Shutdown(shutCtx)
				cancel()
			}
			return
		case <-ticker.C:
			if *quietFlag {
				continue
			}
			st := mgr.Status()
			if len(st.Legs) == 0 {
				continue
			}
			parts := make([]string, 0, len(st.Legs))
			for _, l := range st.Legs {
				parts = append(parts, fmt.Sprintf("%s(%d): Down %.1f / Up %.1f Mbps [%.0fms]",
					l.LegName, l.ActivePipes, l.RxMbps, l.TxMbps, l.AvgRttMs))
			}
			fmt.Printf("\r[PIPES:%d] %s  ==> TOTAL: Down %.1f Mbps | Up %.1f Mbps      ",
				st.TotalPipes, strings.Join(parts, " | "), st.TotalRxMbps, st.TotalTxMbps)
		}
	}
}
