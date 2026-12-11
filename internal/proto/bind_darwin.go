//go:build darwin

package proto

import "syscall"

func makeBindControl(ifaceName, localIP string) func(network, address string, c syscall.RawConn) error {
	ifIdx, _, ok := resolveBindTarget(ifaceName, localIP)
	if !ok || ifIdx <= 0 {
		return nil
	}

	const ipBoundIf = 25
	const ipv6BoundIf = 125
	return func(network, address string, c syscall.RawConn) error {
		_ = c.Control(func(fd uintptr) {
			if network == "tcp6" || network == "udp6" {
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6BoundIf, ifIdx)
			} else {
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIf, ifIdx)
			}
		})
		return nil
	}
}
