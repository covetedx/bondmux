//go:build !linux

package proto

import (
	"net"
	"time"
)

func TuneServerPipeSocket(tc *net.TCPConn) {
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(20 * time.Second)
}
