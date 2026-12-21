// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package netstack is the native "direct" data plane for per-app routing. A
// gVisor userspace TCP/IP stack terminates the direct-bucket flows the router
// hands it (via Inject), then re-dials the real destination on a socket pinned
// to the physical NIC — bypassing the TUN — and splices bytes both ways.
//
// Only direct flows ever reach this stack: the TUN read loop classifies each
// packet (internal/approute) and injects only the direct ones here, while
// proxy/smart flows keep riding the tsubasa tunnel as raw IP (model B). That
// solves the Windows raw-socket limitation (you cannot send raw TCP there) the
// usual way: terminate, then dial bound to the interface
// (IP_UNICAST_IF on Windows, SO_BINDTODEVICE/SO_MARK on Linux).
package tsubasanetstack

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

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
	"github.com/sagernet/gvisor/pkg/waiter"
)

const nicID = 1

const maxMTU = 65535

// udpRelayIdle tears down a spliced UDP flow that has been silent this long. UDP
// never signals EOF, so without this every direct UDP flow (DNS, QUIC) would leak
// its two copy goroutines, gVisor endpoint and bound socket forever. Live flows
// (QUIC keepalives etc.) reset the timer on each packet.
const udpRelayIdle = 60 * time.Second

// Dialer opens the real outbound connection for a terminated direct flow. The
// production dialer pins the socket to the physical NIC so it bypasses the TUN;
// tests inject a fake.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Stats are the engine's counters for the control plane.
type Stats struct {
	TCP      uint64 `json:"tcp"`
	UDP      uint64 `json:"udp"`
	DialFail uint64 `json:"dial_fail"`
}

// Engine is a gVisor netstack that terminates and re-dials direct flows.
type Engine struct {
	stack     *stack.Stack
	ep        *channel.Endpoint
	dialer    Dialer
	out       func([]byte) error // write a stack-produced packet to the TUN
	dialTO    time.Duration
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex // serializes relay registration with Close
	relays    sync.WaitGroup
	closeOnce sync.Once

	cTCP, cUDP, cDialFail atomic.Uint64
}

// New builds the engine. mtu is the TUN MTU; dialer opens NIC-bound outbound
// connections; out writes packets the stack produces (e.g. SYN-ACKs, data to
// the app) back to the TUN.
func New(mtu uint32, dialer Dialer, out func([]byte) error) (*Engine, error) {
	if err := validateMTU(mtu); err != nil {
		return nil, err
	}
	if dialer == nil {
		return nil, fmt.Errorf("netstack: outbound dialer is required")
	}
	if out == nil {
		return nil, fmt.Errorf("netstack: packet output is required")
	}
	// Deviation from yamabiko's internal/netstack: allow external
	// loopback traffic so a gateway can reach services on its own
	// loopback (and local tests can target 127.0.0.1).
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
	// Accept packets for any address and route everything to our NIC, so the
	// stack will terminate connections to arbitrary destinations.
	if err := s.SetPromiscuousMode(nicID, true); err != nil {
		return nil, errf("promiscuous", err)
	}
	if err := s.SetSpoofing(nicID, true); err != nil {
		return nil, errf("spoofing", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{stack: s, ep: ep, dialer: dialer, out: out, dialTO: 10 * time.Second, ctx: ctx, cancel: cancel}

	tcpFwd := tcp.NewForwarder(s, 0, 2048, e.onTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(s, e.onUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
	keep = true
	return e, nil
}

// Inject feeds a raw IP packet (read from the TUN) into the stack. Only direct
// flows should be injected.
func (e *Engine) Inject(pkt []byte) {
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
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pkt),
	})
	e.ep.InjectInbound(proto, pkb)
	pkb.DecRef()
}

// Run pumps packets the stack produces out to the TUN until ctx is done. Call
// it in its own goroutine.
func (e *Engine) Run(ctx context.Context) {
	for {
		pkb := e.ep.ReadContext(ctx)
		if pkb == nil {
			return // ctx cancelled
		}
		buf := pkb.ToBuffer()
		_ = e.out(buf.Flatten())
		buf.Release()
		pkb.DecRef()
	}
}

// Close releases the stack.
func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.cancel()
		e.mu.Unlock()
		e.ep.Close()
		e.stack.Close()
		e.relays.Wait()
	})
}

// Snapshot returns the engine counters.
func (e *Engine) Snapshot() Stats {
	return Stats{TCP: e.cTCP.Load(), UDP: e.cUDP.Load(), DialFail: e.cDialFail.Load()}
}

func (e *Engine) onTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		r.Complete(true) // send RST
		return
	}
	r.Complete(false)
	go e.relay("tcp", gonet.NewTCPConn(&wq, ep), dstOf(id))
}

func (e *Engine) onUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		return false
	}
	go e.relay("udp", gonet.NewUDPConn(&wq, ep), dstOf(id))
	return true
}

// relay dials the destination (bound to the physical NIC) and splices it with
// the terminated app connection.
func (e *Engine) relay(network string, app net.Conn, dst string) {
	e.mu.Lock()
	if e.ctx.Err() != nil {
		e.mu.Unlock()
		_ = app.Close()
		return
	}
	e.relays.Add(1)
	e.mu.Unlock()
	defer e.relays.Done()
	defer app.Close()
	stopApp := context.AfterFunc(e.ctx, func() { _ = app.Close() })
	defer stopApp()
	ctx, cancel := context.WithTimeout(e.ctx, e.dialTO)
	remote, err := e.dialer.DialContext(ctx, network, dst)
	cancel()
	if err != nil {
		e.cDialFail.Add(1)
		return
	}
	defer remote.Close()
	stopRemote := context.AfterFunc(e.ctx, func() { _ = remote.Close() })
	defer stopRemote()
	if network == "udp" {
		e.cUDP.Add(1)
	} else {
		e.cTCP.Add(1)
	}
	idle := time.Duration(0)
	if network == "udp" {
		idle = udpRelayIdle
	}
	splice(app, remote, idle)
}

// splice copies bytes in both directions until either side closes. When idle > 0
// (UDP) each direction uses an idle read deadline so a quiet flow is reaped, since
// UDP never signals EOF on its own; TCP (idle == 0) relies on EOF/CloseWrite.
func splice(a, b net.Conn, idle time.Duration) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		if idle > 0 {
			copyIdle(dst, src, idle)
		} else {
			if _, err := io.Copy(dst, src); err != nil {
				_ = a.Close()
				_ = b.Close()
				done <- struct{}{}
				return
			}
		}
		// Unblock the other direction.
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
}

// copyIdle copies src->dst, resetting an idle read deadline before each read so a
// flow that goes silent for idle is torn down (the caller then closes dst, which
// unblocks the opposite direction). One datagram per Read preserves UDP boundaries.
func copyIdle(dst, src net.Conn, idle time.Duration) {
	buf := make([]byte, 64*1024)
	for {
		_ = src.SetReadDeadline(time.Now().Add(idle))
		n, err := src.Read(buf)
		if n > 0 || err == nil { // zero-length UDP datagrams are still messages
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return // EOF, idle timeout, or closed
		}
	}
}

// dstOf renders the destination a flow was opened to: in gVisor's forwarder the
// connection's LocalAddress/LocalPort is the address the app dialed.
func dstOf(id stack.TransportEndpointID) string {
	ip := net.IP(id.LocalAddress.AsSlice())
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(id.LocalPort)))
}

func errf(what string, e tcpip.Error) error {
	return &stackError{what: what, msg: e.String()}
}

type stackError struct{ what, msg string }

func (e *stackError) Error() string { return "netstack: " + e.what + ": " + e.msg }
