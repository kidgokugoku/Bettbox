// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !no_tsubasa

package tsubasanetstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
)

// Originator is the outbound for the SOCKS/HTTP inbound (system-proxy mode): a
// gVisor stack that *originates* TCP connections (and DNS) out through the
// tsubasa tunnel, instead of terminating them like Engine. The stack's link
// endpoint is bridged to the wire (Inject = tunnel→stack, the out callback =
// stack→tunnel), so a SOCKS CONNECT becomes real IP packets the exit NATs out —
// no TUN needed on the client. DNS for domain targets is resolved through the
// same tunnel (no leak), to a configured overseas resolver.
type Originator struct {
	stack    *stack.Stack
	ep       *channel.Endpoint
	out      func([]byte) error
	resolver *net.Resolver
	dnsAddr  tcpip.FullAddress

	mu     sync.RWMutex
	closed bool
}

// NewOriginator builds the stack. local is the inner (tun-addr) source address
// the stack originates from; dnsResolver is the resolver domains are looked up
// against (through the tunnel); out writes the stack's packets to the wire.
func NewOriginator(mtu uint32, local, dnsResolver netip.Addr, out func([]byte) error) (*Originator, error) {
	if err := validateMTU(mtu); err != nil {
		return nil, err
	}
	if !local.Is4() || local.IsUnspecified() || local.IsMulticast() {
		return nil, errors.New("netstack: originator local address must be a usable IPv4 unicast address")
	}
	if dnsResolver.IsValid() && !dnsResolver.Is4() {
		return nil, errors.New("netstack: originator DNS resolver must be IPv4 (v1)")
	}
	if out == nil {
		return nil, errors.New("netstack: originator packet output is required")
	}
	// Deviation from yamabiko's internal/netstack: allow external
	// loopback traffic so replies from a loopback target at the exit
	// are not dropped as martian.
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocolWithOptions(ipv4.Options{AllowExternalLoopbackTraffic: true}),
			ipv6.NewProtocolWithOptions(ipv6.Options{AllowExternalLoopbackTraffic: true}),
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol, udp.NewProtocol,
		},
	})
	ep := channel.New(512, mtu, "")
	keep := false
	defer func() {
		if !keep {
			ep.Close()
			s.Close()
		}
	}()
	if err := s.CreateNIC(nicID, ep); err != nil {
		return nil, errf("create NIC", err)
	}
	la := local.As4()
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFromSlice(la[:]).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		return nil, errf("add address", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	o := &Originator{stack: s, ep: ep, out: out}
	if dnsResolver.Is4() {
		da := dnsResolver.As4()
		o.dnsAddr = tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(da[:]), Port: 53}
		o.resolver = &net.Resolver{PreferGo: true, Dial: o.dialDNS}
	}
	keep = true
	return o, nil
}

// AddAddress gives the stack another address to originate from. With an IPv6
// one a target that is an IPv6 address is reached, from it; without, the
// stack has no way to such a target and the dial fails.
func (o *Originator) AddAddress(a netip.Addr) error {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
		return errors.New("netstack: an originator's address must be a usable unicast address")
	}
	proto := ipv4.ProtocolNumber
	if a.Is6() {
		proto = ipv6.ProtocolNumber
	}
	if err := o.stack.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          proto,
		AddressWithPrefix: tcpip.AddrFromSlice(a.AsSlice()).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		return errf("add address", err)
	}
	return nil
}

// Inject feeds a tunnel reply packet into the stack.
func (o *Originator) Inject(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	var proto tcpip.NetworkProtocolNumber
	switch pkt[0] >> 4 {
	case 4:
		proto = header.IPv4ProtocolNumber
	case 6:
		proto = header.IPv6ProtocolNumber
	default:
		return
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.closed {
		return
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
	o.ep.InjectInbound(proto, pkb)
	pkb.DecRef()
}

// Run pumps the stack's outbound packets to the wire until ctx is done.
func (o *Originator) Run(ctx context.Context) {
	for {
		pkb := o.ep.ReadContext(ctx)
		if pkb == nil {
			return
		}
		b := pkb.ToBuffer()
		_ = o.out(b.Flatten())
		b.Release()
		pkb.DecRef()
	}
}

// Close releases the stack. It is safe to call more than once.
func (o *Originator) Close() {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return
	}
	o.closed = true
	o.mu.Unlock()
	o.ep.Close()
	o.stack.Close()
}

// ResolveIP resolves host to an IPv4 address through the originator's tunnel
// DNS resolver so packet-mode UDP lookups do not leak to the local resolver.
func (o *Originator) ResolveIP(ctx context.Context, host string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap(), nil
	}
	if o.resolver == nil {
		return netip.Addr{}, errors.New("netstack: no resolver for domain target")
	}
	ips, err := o.resolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("netstack: resolve %s: %w", host, err)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			if addr, ok := netip.AddrFromSlice(v4); ok {
				return addr.Unmap(), nil
			}
		}
	}
	return netip.Addr{}, errors.New("netstack: resolve " + host + ": no A record")
}

// DialContext opens a TCP connection, or a connected UDP socket, to addr
// (host:port) through the tunnel. Domains are resolved via the configured
// overseas resolver (through the tunnel).
func (o *Originator) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	udp := network == "udp" || network == "udp4" || network == "udp6"
	if network != "tcp" && network != "tcp4" && network != "tcp6" && !udp {
		return nil, errors.New("netstack: unsupported target network " + network)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	if port <= 0 || port > 0xFFFF {
		return nil, errors.New("netstack: target port out of range")
	}
	if host == "" {
		return nil, errors.New("netstack: target host is empty")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		if o.resolver == nil {
			return nil, errors.New("netstack: no resolver for domain target")
		}
		ips, rerr := o.resolver.LookupIP(ctx, "ip4", host)
		if rerr != nil {
			return nil, fmt.Errorf("netstack: resolve %s: %w", host, rerr)
		}
		if len(ips) == 0 {
			return nil, errors.New("netstack: resolve " + host + ": no A record")
		}
		ip = ips[0]
	}
	proto, a := ipv4.ProtocolNumber, ip.To4()
	if a == nil {
		proto, a = ipv6.ProtocolNumber, ip.To16()
	}
	full := tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(a), Port: uint16(port)}
	if udp {
		c, err := gonet.DialUDP(o.stack, nil, &full, proto)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	return gonet.DialContextTCP(ctx, o.stack, full, proto)
}

// dialDNS gives the Go resolver a connection to the configured resolver,
// carried by the stack (hence the tunnel), so domain lookups neither leak nor
// get the local network's answers.
// Go retries truncated UDP answers over TCP, so both transports must be real.
func (o *Originator) dialDNS(ctx context.Context, network, _ string) (net.Conn, error) {
	dst := o.dnsAddr
	switch network {
	case "udp", "udp4":
		c, err := gonet.DialUDP(o.stack, nil, &dst, ipv4.ProtocolNumber)
		if err != nil {
			return nil, err
		}
		return c, nil
	case "tcp", "tcp4":
		return gonet.DialContextTCP(ctx, o.stack, dst, ipv4.ProtocolNumber)
	default:
		return nil, errors.New("netstack: unsupported DNS network " + network)
	}
}
