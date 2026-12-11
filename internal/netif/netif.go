package netif

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

type InterfaceInfo struct {
	Name         string `json:"name"`
	IPv4         string `json:"ipv4"`
	Kind         string `json:"kind"`
	Up           bool   `json:"up"`
	AutoEligible bool   `json:"auto_eligible"`
}

var virtualNamePatterns = []string{
	"lo",
	"loopback",
	"docker",
	"br-",
	"veth",
	"virbr",
	"vmnet",
	"vbox",
	"utun",
	"wg",
	"wireguard",
	"tailscale",
	"zt",
	"zerotier",
	"wsl",
	"vethernet",
	"hyper-v",
	"bluetooth",
	"tun",
	"tap",
	"wintun",
	"mqvpn",
	"teredo",
	"isatap",
	"npcap",
}

func IsVirtualName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return true
	}
	for _, pat := range virtualNamePatterns {
		if pat == "lo" || pat == "wg" || pat == "zt" || pat == "tun" || pat == "tap" {
			if lower == pat || strings.HasPrefix(lower, pat) && len(lower) > len(pat) && isDigitOrSep(lower[len(pat)]) {
				return true
			}
			continue
		}
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

func isDigitOrSep(b byte) bool {
	return (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.' || b == ' '
}

func ClassifyKind(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "usb") ||
		strings.Contains(lower, "rndis") ||
		strings.Contains(lower, "ndis") ||
		strings.Contains(lower, "android") ||
		strings.Contains(lower, "wwan") ||
		strings.Contains(lower, "cellular") ||
		strings.Contains(lower, "mobile"):
		return "USB Mobile"
	case strings.Contains(lower, "wi-fi") ||
		strings.Contains(lower, "wifi") ||
		strings.Contains(lower, "wlan") ||
		strings.Contains(lower, "wireless") ||
		strings.Contains(lower, "kablosuz") ||
		strings.Contains(lower, "802.11"):
		return "Wi-Fi"
	default:
		return "Ethernet"
	}
}

func EvaluateInterface(name string, flags net.Flags, ips []net.IP) InterfaceInfo {
	up := flags&net.FlagUp != 0
	var ipv4 string
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() {
			continue
		}
		ipv4 = ip4.String()
		break
	}

	eligible := up &&
		ipv4 != "" &&
		flags&net.FlagLoopback == 0 &&
		flags&net.FlagPointToPoint == 0 &&
		!IsVirtualName(name)

	return InterfaceInfo{
		Name:         name,
		IPv4:         ipv4,
		Kind:         ClassifyKind(name),
		Up:           up,
		AutoEligible: eligible,
	}
}

func List() ([]InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]InterfaceInfo, 0, len(ifaces))
	for _, ifi := range ifaces {
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		var ips []net.IP
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				ips = append(ips, ipn.IP)
			}
		}
		out = append(out, EvaluateInterface(ifi.Name, ifi.Flags, ips))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AutoEligible != out[j].AutoEligible {
			return out[i].AutoEligible
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func DiscoverAuto() ([]InterfaceInfo, error) {
	all, err := List()
	if err != nil {
		return nil, err
	}
	var out []InterfaceInfo
	for _, info := range all {
		if info.AutoEligible {
			out = append(out, info)
		}
	}
	return out, nil
}

func ResolveIPv4(interfaceName string) (string, error) {
	ifi, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return "", err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return "", err
	}
	var ips []net.IP
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			ips = append(ips, ipn.IP)
		}
	}
	info := EvaluateInterface(ifi.Name, ifi.Flags, ips)
	if !info.Up {
		return "", fmt.Errorf("interface %q is down", interfaceName)
	}
	if info.IPv4 == "" {
		return "", fmt.Errorf("interface %q has no active IPv4 address", interfaceName)
	}
	return info.IPv4, nil
}
