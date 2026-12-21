package dialer

import (
	"context"
	"net"
	"net/netip"
	"syscall"
)

func NewSocketControl(destination netip.Addr, options ...Option) SocketControl {
	opt := applyOptions(options...)
	return func(network, address string, conn syscall.RawConn) error {
		if DefaultSocketHook != nil {
			return DefaultSocketHook(network, address, conn)
		}
		d := &net.Dialer{}
		interfaceName := opt.interfaceName
		if interfaceName == "" {
			interfaceName = DefaultInterface.Load()
		}
		if interfaceName == "" {
			if finder := DefaultInterfaceFinder.Load(); finder != nil {
				interfaceName = finder.FindInterfaceName(destination)
			}
		}
		if interfaceName != "" {
			bind := bindIfaceToDialer
			if opt.fallbackBind {
				bind = fallbackBindIfaceToDialer
			}
			if err := bind(interfaceName, d, network, destination); err != nil {
				return err
			}
		}
		routingMark := opt.routingMark
		if routingMark == 0 {
			routingMark = int(DefaultRoutingMark.Load())
		}
		if routingMark != 0 {
			bindMarkToDialer(routingMark, d, network, destination)
		}
		if d.ControlContext != nil {
			return d.ControlContext(context.TODO(), network, address, conn)
		}
		return nil
	}
}
