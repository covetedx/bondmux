package netif

import (
	"net"
	"testing"
)

func TestFilterVirtualAndLinkLocal(t *testing.T) {
	cases := []struct {
		name     string
		flags    net.Flags
		ip       string
		eligible bool
	}{
		{"Wi-Fi", net.FlagUp | net.FlagBroadcast, "192.168.1.10", true},
		{"Ethernet", net.FlagUp | net.FlagBroadcast, "10.0.0.5", true},
		{"en0", net.FlagUp | net.FlagBroadcast, "192.168.1.25", true},
		{"usb0", net.FlagUp | net.FlagBroadcast, "192.168.42.129", true},
		{"docker0", net.FlagUp | net.FlagBroadcast, "172.17.0.1", false},
		{"veth123abc", net.FlagUp | net.FlagBroadcast, "172.18.0.2", false},
		{"br-abcdef", net.FlagUp | net.FlagBroadcast, "172.19.0.1", false},
		{"utun0", net.FlagUp | net.FlagPointToPoint, "10.64.0.2", false},
		{"wg0", net.FlagUp | net.FlagPointToPoint, "10.66.0.1", false},
		{"tailscale0", net.FlagUp | net.FlagPointToPoint, "100.64.0.1", false},
		{"vEthernet (WSL)", net.FlagUp | net.FlagBroadcast, "172.20.16.1", false},
		{"Bluetooth Network Connection", net.FlagUp | net.FlagBroadcast, "192.168.50.1", false},
		{"Loopback Pseudo-Interface 1", net.FlagUp | net.FlagLoopback, "127.0.0.1", false},
		{"Ethernet 2", net.FlagUp | net.FlagBroadcast, "169.254.1.2", false},
		{"Wi-Fi 2", net.FlagBroadcast, "192.168.1.11", false},
	}

	for _, tc := range cases {
		info := EvaluateInterface(tc.name, tc.flags, []net.IP{net.ParseIP(tc.ip)})
		if info.AutoEligible != tc.eligible {
			t.Errorf("EvaluateInterface(%q, ip=%s): got AutoEligible=%v, want %v",
				tc.name, tc.ip, info.AutoEligible, tc.eligible)
		}
	}
}

func TestClassifyKind(t *testing.T) {
	cases := map[string]string{
		"Wi-Fi":        "Wi-Fi",
		"wlan0":        "Wi-Fi",
		"Wireless LAN": "Wi-Fi",
		"usb0":         "USB Mobile",
		"rndis0":       "USB Mobile",
		"USB Ethernet": "USB Mobile",
		"Remote NDIS":  "USB Mobile",
		"Ethernet":     "Ethernet",
		"eth0":         "Ethernet",
		"en0":          "Ethernet",
	}
	for name, want := range cases {
		if got := ClassifyKind(name); got != want {
			t.Errorf("ClassifyKind(%q) = %q, want %q", name, got, want)
		}
	}
}
