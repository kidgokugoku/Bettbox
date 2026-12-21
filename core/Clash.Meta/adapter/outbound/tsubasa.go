// Tsubasa outbound adapter.
//
// tsubasa (https://github.com/AFK-in-RL/tsubasa) is a UDP tunnel for lossy
// paths: FEC instead of retransmission, multipath, handshake camouflage.
// The server end is tsubasa-tun run as a gateway with -streams, which
// announces stream support; the client then opens one reliable stream per
// TCP connection (the exit dials the target) and datagram flows for UDP,
// instead of carrying raw IP packets. That is the same mode yamabiko's
// SOCKS inbound uses (yamabiko/internal/yamabiko/socksmode.go), minus the
// gVisor netstack (component/tsubasanetstack, copied from yamabiko's
// internal/netstack) as the fallback for servers without streams and for
// the TCP/TLS stream transport, which has no stream-opening API.
//
// tsubasa is source-available under the PolyForm Noncommercial License
// 1.0.0. This adapter is for personal, noncommercial use; do not ship it
// in a distributed build without checking that license against this
// project's GPL-3.0.

package outbound

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/tsubasanetstack"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/streamconn"
)

type TsubasaOption struct {
	BasicOption
	Name     string `proxy:"name"`
	Server   string `proxy:"server"`
	Port     int    `proxy:"port"`
	Password string `proxy:"password"`
	UDP      bool   `proxy:"udp,omitempty"`

	// Transport is the wire to the server: "udp" (default), "faketcp",
	// "auto" (UDP with fake-TCP fallback), or "tcp" (the TCP/TLS stream
	// transport, for paths that block UDP; traffic then goes through
	// the netstack as IP packets, and the server must listen with
	// -tcp-listen). Set tcp-sni for TLS.
	Transport   string `proxy:"transport,omitempty"`
	TCPSNI      string `proxy:"tcp-sni,omitempty"`
	TCPInsecure bool   `proxy:"tcp-insecure,omitempty"`

	FEC   bool `proxy:"fec,omitempty"`
	Paths int  `proxy:"paths,omitempty"`
	// Obfs wraps the wire in the PSK-keyed obfuscation layer; the server
	// must be set alike. ObfsPrefix is "none" (default) or "tls".
	Obfs       bool   `proxy:"obfs,omitempty"`
	ObfsPrefix string `proxy:"obfs-prefix,omitempty"`
	// Look is the wire camouflage: "" (as obfs says) or "quic"; LookName
	// is the server name the QUIC handshake asks for. Server must match.
	Look     string `proxy:"look,omitempty"`
	LookName string `proxy:"look-name,omitempty"`

	MTU       int    `proxy:"mtu,omitempty"`
	Window    string `proxy:"window,omitempty"`
	Policy    string `proxy:"policy,omitempty"`
	Calibrate *bool  `proxy:"calibrate,omitempty"`
	CC        bool   `proxy:"cc,omitempty"`
	Keepalive int    `proxy:"keepalive,omitempty"` // seconds
}

// tsubasaApp bridges the relay client's packet I/O to the netstack
// originator, as yamabiko's socks mode does: packets the originator
// emits are tunnelled, tunnelled replies are injected back. When the
// server takes streams, TCP/UDP bypass this and go as streams instead.
type tsubasaApp struct {
	ns *tsubasanetstack.Originator
	q  chan []byte
}

func (a *tsubasaApp) ReadPacket() ([]byte, error) {
	select {
	case p := <-a.q:
		return p, nil
	case <-time.After(time.Second):
		return nil, relay.ErrNoPacket
	}
}
func (a *tsubasaApp) WritePacket(p []byte) error { a.ns.Inject(p); return nil }
func (a *tsubasaApp) Close() error               { return nil }

// tsubasaSession is one running tunnel: a relay client (UDP/faketcp/auto)
// or stream client (tcp), plus the netstack originator behind it.
type tsubasaSession struct {
	start  func(ctx context.Context) error
	udp    *relay.Client // nil on the tcp transport
	origin *tsubasanetstack.Originator
}

func (s *tsubasaSession) dialTCP(ctx context.Context, addr string) (net.Conn, error) {
	if s.udp != nil && s.udp.StreamsAvailable() {
		return s.udp.OpenStream(addr)
	}
	return s.origin.DialContext(ctx, "tcp", addr)
}

func (s *tsubasaSession) openUDP(ctx context.Context, addr string) (relay.DatagramFlow, error) {
	if s.udp != nil && s.udp.DatagramsAvailable() {
		return s.udp.OpenUDP(addr)
	}
	// Packet mode: a connected UDP socket inside the tunnel.
	conn, err := s.origin.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	return &tsubasaConnFlow{conn: conn}, nil
}

// tsubasaConnFlow adapts a connected UDP net.Conn to relay.DatagramFlow.
type tsubasaConnFlow struct{ conn net.Conn }

func (f *tsubasaConnFlow) SendDatagram(p []byte) error {
	_, err := f.conn.Write(p)
	return err
}
func (f *tsubasaConnFlow) ReadDatagram() ([]byte, error) {
	buf := make([]byte, 65535)
	n, err := f.conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}
func (f *tsubasaConnFlow) SetReadDeadline(t time.Time) error {
	return f.conn.SetReadDeadline(t)
}
func (f *tsubasaConnFlow) Close() error { return f.conn.Close() }

type Tsubasa struct {
	*Base
	option TsubasaOption

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	client  *tsubasaSession
	started chan struct{} // closed when the first Start attempt resolves
	startErr error
	closed  bool
}

func NewTsubasa(option TsubasaOption) (*Tsubasa, error) {
	if option.Server == "" {
		return nil, errors.New("tsubasa: server is required")
	}
	if option.Port == 0 {
		return nil, errors.New("tsubasa: port is required")
	}
	if option.Password == "" {
		return nil, errors.New("tsubasa: password is required")
	}
	switch option.Transport {
	case "", "udp", "faketcp", "auto", "tcp":
	default:
		return nil, fmt.Errorf("tsubasa: transport %q: want udp|faketcp|auto|tcp", option.Transport)
	}
	if _, err := relay.ParseWindowIPTotal(option.Window); err != nil {
		return nil, fmt.Errorf("tsubasa: window: %w", err)
	}
	if _, err := relay.ParsePolicy(option.Policy); err != nil {
		return nil, fmt.Errorf("tsubasa: policy: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t := &Tsubasa{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
			Type:         C.Tsubasa,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: option,
		ctx:    ctx,
		cancel: cancel,
	}
	t.dialer = option.NewDialer(t.DialOptions())
	return t, nil
}

// ensureClient starts the tunnel on first use and waits for the handshake.
// relay.Client.Start retries the handshake until its context ends, so it
// runs on the adapter's own context; the caller's context only bounds the
// wait.
func (t *Tsubasa) ensureClient(ctx context.Context) (*tsubasaSession, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, errors.New("tsubasa: outbound closed")
	}
	if t.client == nil {
		client, err := t.buildClient(ctx)
		if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		t.client = client
		t.started = make(chan struct{})
		go func() {
			err := client.start(t.ctx)
			t.mu.Lock()
			t.startErr = err
			t.mu.Unlock()
			close(t.started)
		}()
	}
	client, started := t.client, t.started
	t.mu.Unlock()

	select {
	case <-started:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.ctx.Done():
		return nil, errors.New("tsubasa: outbound closed")
	}
	t.mu.Lock()
	err := t.startErr
	t.mu.Unlock()
	if err != nil {
		// Start only returns on context end or a bad config; either way
		// this client will not come up. Drop it so a later dial retries
		// with a fresh one.
		t.mu.Lock()
		if t.client == client {
			t.client = nil
			t.started = nil
			t.startErr = nil
		}
		t.mu.Unlock()
		return nil, fmt.Errorf("tsubasa: %w", err)
	}
	return client, nil
}

func (t *Tsubasa) buildClient(ctx context.Context) (*tsubasaSession, error) {
	opt := t.option

	// Resolve the server through mihomo's resolver so DNS rules apply.
	serverAddr := t.Addr()
	if ip := net.ParseIP(opt.Server); ip == nil {
		ips, err := t.dialer.DialContext(ctx, "udp", serverAddr)
		if err == nil {
			// A UDP "dial" only resolves and picks a route; take the
			// resolved remote address and close.
			serverAddr = ips.RemoteAddr().String()
			ips.Close()
		} else {
			log.Debugln("[Tsubasa] resolve %s via dialer failed, using system resolver: %v", serverAddr, err)
		}
	}
	udpAddr, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		return nil, fmt.Errorf("tsubasa: resolve server: %w", err)
	}

	win, _ := relay.ParseWindowIPTotal(opt.Window)
	pol, _ := relay.ParsePolicy(opt.Policy)
	mtu := opt.MTU
	if mtu == 0 {
		mtu = 1452
	}
	calibrate := true
	if opt.Calibrate != nil {
		calibrate = *opt.Calibrate
	}
	cfg := relay.Config{
		// DerivePSK is Argon2id with 64 MiB by design; yamabiko derives
		// the same way (pskFor), so the password matches the server's.
		PSK:       crypto.DerivePSK(opt.Password),
		Win:       win,
		MaxWire:   mtu,
		Policy:    pol,
		Calibrate: calibrate,
		FEC: relay.FECConfig{
			Enabled: opt.FEC,
			MaxGen:  16,
			HARQ:    true,
		},
		CC:         opt.CC,
		Obfs:       opt.Obfs,
		ObfsPrefix: opt.ObfsPrefix,
		Look:       opt.Look,
		LookName:   opt.LookName,
		Reorder:    true,
		Paths:      opt.Paths,
	}
	cfg.Measure = cfg.CC
	if cfg.Obfs && cfg.ObfsPrefix == "" {
		cfg.ObfsPrefix = "none"
	}

	// The netstack originator carries IP packets when streams are not
	// available. Inner addresses match yamabiko's socks mode defaults.
	q := make(chan []byte, 512)
	origin, err := tsubasanetstack.NewOriginator(1420, netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("1.1.1.1"), func(p []byte) error {
		select {
		case q <- append([]byte(nil), p...):
		default: // drop on overflow rather than stall the stack
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("tsubasa: netstack: %w", err)
	}
	go origin.Run(t.ctx)
	app := &tsubasaApp{ns: origin, q: q}

	if opt.Transport == "tcp" {
		var tlsConf *tls.Config
		if sni := opt.TCPSNI; sni != "" {
			tlsConf = streamconn.ClientTLSConfig(sni, opt.TCPInsecure)
		}
		sc := relay.NewStreamPacketClient(app, relay.StreamDialer(udpAddr.String(), tlsConf), cfg)
		return &tsubasaSession{start: sc.Start, origin: origin}, nil
	}
	cfg.Transport = opt.Transport // "", "udp", "faketcp", "auto"
	keepalive := time.Duration(opt.Keepalive) * time.Second
	if opt.Keepalive == 0 {
		keepalive = 15 * time.Second
	}
	uc := relay.NewPacketClient(app, []*net.UDPAddr{udpAddr}, cfg, keepalive)
	return &tsubasaSession{start: uc.Start, udp: uc, origin: origin}, nil
}

func (t *Tsubasa) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	client, err := t.ensureClient(ctx)
	if err != nil {
		return nil, err
	}
	// With streams, the hostname is sent as-is and resolved by the
	// exit, like yamabiko's stream dialer; without, the netstack
	// resolves through the tunnel.
	conn, err := client.dialTCP(ctx, metadata.RemoteAddress())
	if err != nil {
		return nil, err
	}
	return NewConn(conn, t), nil
}

func (t *Tsubasa) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	client, err := t.ensureClient(ctx)
	if err != nil {
		return nil, err
	}
	pc := newTsubasaPacketConn(ctx, client)
	return NewPacketConn(pc, t), nil
}

// ResolveUDP is a no-op: datagram flows are opened by hostname and the
// exit resolves, so there is nothing to resolve locally.
func (t *Tsubasa) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	return nil
}

func (t *Tsubasa) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

func (t *Tsubasa) Close() error {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	t.cancel()
	return nil
}

// tsubasaPacketConn adapts per-target datagram flows to net.PacketConn:
// WriteTo opens (or reuses) a flow to that target, ReadFrom multiplexes
// the flows' replies.
type tsubasaPacketConn struct {
	ctx    context.Context
	client *tsubasaSession

	mu     sync.Mutex
	flows  map[string]relay.DatagramFlow
	closed bool

	recv chan tsubasaDatagram
	done chan struct{}

	readDeadlineMu sync.Mutex
	readDeadline   time.Time
}

type tsubasaDatagram struct {
	data []byte
	addr net.Addr
}

func newTsubasaPacketConn(ctx context.Context, client *tsubasaSession) *tsubasaPacketConn {
	return &tsubasaPacketConn{
		ctx:    ctx,
		client: client,
		flows:  make(map[string]relay.DatagramFlow),
		recv:   make(chan tsubasaDatagram, 64),
		done:   make(chan struct{}),
	}
}

func (pc *tsubasaPacketConn) flowFor(addr net.Addr) (relay.DatagramFlow, error) {
	key := addr.String()
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.closed {
		return nil, net.ErrClosed
	}
	if f, ok := pc.flows[key]; ok {
		return f, nil
	}
	f, err := pc.client.openUDP(pc.ctx, key)
	if err != nil {
		return nil, err
	}
	pc.flows[key] = f
	go pc.pump(key, f, addr)
	return f, nil
}

func (pc *tsubasaPacketConn) pump(key string, f relay.DatagramFlow, addr net.Addr) {
	for {
		data, err := f.ReadDatagram()
		if err != nil {
			pc.mu.Lock()
			if pc.flows[key] == f {
				delete(pc.flows, key)
			}
			pc.mu.Unlock()
			return
		}
		select {
		case pc.recv <- tsubasaDatagram{data: data, addr: addr}:
		case <-pc.done:
			return
		}
	}
}

func (pc *tsubasaPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	pc.readDeadlineMu.Lock()
	deadline := pc.readDeadline
	pc.readDeadlineMu.Unlock()

	var timeout <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(d)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case dg := <-pc.recv:
		return copy(p, dg.data), dg.addr, nil
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	case <-pc.done:
		return 0, nil, net.ErrClosed
	}
}

func (pc *tsubasaPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f, err := pc.flowFor(addr)
	if err != nil {
		return 0, err
	}
	if err := f.SendDatagram(p); err != nil {
		if errors.Is(err, relay.ErrDatagramTooLarge) {
			// Lost like a datagram past the path MTU; the flow goes on.
			return len(p), nil
		}
		return 0, err
	}
	return len(p), nil
}

func (pc *tsubasaPacketConn) Close() error {
	pc.mu.Lock()
	if pc.closed {
		pc.mu.Unlock()
		return nil
	}
	pc.closed = true
	flows := pc.flows
	pc.flows = make(map[string]relay.DatagramFlow)
	pc.mu.Unlock()
	close(pc.done)
	for _, f := range flows {
		f.Close()
	}
	return nil
}

func (pc *tsubasaPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (pc *tsubasaPacketConn) SetDeadline(t time.Time) error {
	pc.SetReadDeadline(t)
	return nil
}

func (pc *tsubasaPacketConn) SetReadDeadline(t time.Time) error {
	pc.readDeadlineMu.Lock()
	pc.readDeadline = t
	pc.readDeadlineMu.Unlock()
	return nil
}

func (pc *tsubasaPacketConn) SetWriteDeadline(time.Time) error { return nil }
