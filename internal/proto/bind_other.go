//go:build !windows && !linux && !darwin

package proto

import "syscall"

func makeBindControl(ifaceName, localIP string) func(network, address string, c syscall.RawConn) error {
	return nil
}
