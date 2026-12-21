// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !no_tsubasa

package tsubasanetstack

import (
	"fmt"

	"github.com/sagernet/gvisor/pkg/tcpip"
)

const (
	nicID  = 1
	maxMTU = 65535
)

func validateMTU(mtu uint32) error {
	if mtu == 0 || mtu > maxMTU {
		return fmt.Errorf("netstack: mtu %d out of range 1..%d", mtu, maxMTU)
	}
	return nil
}

func errf(what string, e tcpip.Error) error {
	return &stackError{what: what, msg: e.String()}
}

type stackError struct{ what, msg string }

func (e *stackError) Error() string { return "netstack: " + e.what + ": " + e.msg }
