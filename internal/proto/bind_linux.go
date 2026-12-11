//go:build linux

package proto

import (
	"errors"
	"log"
	"sync"
	"syscall"
)

var linuxBindWarnOnce sync.Once

func makeBindControl(ifaceName, localIP string) func(network, address string, c syscall.RawConn) error {
	_, name, ok := resolveBindTarget(ifaceName, localIP)
	if !ok || name == "" {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		_ = c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, name)
		})
		if sockErr != nil {
			if errors.Is(sockErr, syscall.EPERM) || errors.Is(sockErr, syscall.EACCES) {
				linuxBindWarnOnce.Do(func() {
					log.Printf("Note: SO_BINDTODEVICE requires CAP_NET_RAW (e.g. sudo setcap cap_net_raw+ep bondmux-client); falling back to source-IP binding")
				})
				return nil
			}
			return sockErr
		}
		return nil
	}
}
