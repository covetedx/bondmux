//go:build linux

package proto

import (
	"net"
	"syscall"
	"time"
)

const tcpNotsentLowat = 25

func TuneServerPipeSocket(tc *net.TCPConn) {
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(20 * time.Second)
	raw, err := tc.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpNotsentLowat, 128*1024)
	})
}
