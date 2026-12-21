// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !windows && !linux

package tsubasanetstack

import (
	"net"
	"syscall"
)

// NewBoundDialer falls back to an unbound dialer on platforms without an
// interface-binding implementation yet (the OS default route applies).
func NewBoundDialer(ifaceIndex int, ifaceName string) Dialer {
	_, _ = ifaceIndex, ifaceName
	return &net.Dialer{}
}

// BindControl is nil where sockets cannot be bound to an interface yet: they
// go by the routing table.
func BindControl(int, string) func(network, address string, c syscall.RawConn) error { return nil }
