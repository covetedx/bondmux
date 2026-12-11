//go:build !windows

package main

import "errors"

type SystemProxyController struct{}

func NewSystemProxyController() *SystemProxyController { return &SystemProxyController{} }

func (c *SystemProxyController) Supported() bool { return false }

func (c *SystemProxyController) Enabled() bool { return false }

func (c *SystemProxyController) Enable(_ string) error {
	return errors.New("automatic system proxy toggle is only supported on Windows; configure HTTP_PROXY / SOCKS5 manually")
}

func (c *SystemProxyController) Restore() error { return nil }
