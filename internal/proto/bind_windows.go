//go:build windows

package proto

import (
	"encoding/binary"
	"syscall"
)

func makeBindControl(ifaceName, localIP string) func(network, address string, c syscall.RawConn) error {
	ifIdx, _, ok := resolveBindTarget(ifaceName, localIP)
	if !ok || ifIdx <= 0 {
		return nil
	}

	const ipUnicastIf = 31
	const ipv6UnicastIf = 31
	var optV4 [4]byte
	binary.BigEndian.PutUint32(optV4[:], uint32(ifIdx))
	var optV6 [4]byte
	binary.LittleEndian.PutUint32(optV6[:], uint32(ifIdx))

	return func(network, address string, c syscall.RawConn) error {
		_ = c.Control(func(fd uintptr) {
			if network == "tcp6" || network == "udp6" {
				_ = syscall.Setsockopt(syscall.Handle(fd), syscall.IPPROTO_IPV6, ipv6UnicastIf, &optV6[0], 4)
			} else {
				_ = syscall.Setsockopt(syscall.Handle(fd), syscall.IPPROTO_IP, ipUnicastIf, &optV4[0], 4)
			}
		})
		return nil
	}
}
