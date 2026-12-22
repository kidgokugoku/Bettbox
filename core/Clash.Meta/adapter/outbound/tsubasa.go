//go:build !no_tsubasa

// Tsubasa outbound adapter.
//
// tsubasa (https://github.com/AFK-in-RL/tsubasa) is a UDP tunnel for lossy
// paths: FEC instead of retransmission, multipath, handshake camouflage.
// The server end is tsubasa-tun run as a gateway with -streams, which
// announces stream support; the client then opens one reliable stream per
// TCP connection (the exit dials the target) and datagram flows for UDP,
// instead of carrying raw IP packets. That is the same mode yamabiko's
// SOCKS inbound uses (yamabiko/internal/yamabiko/socksmode.go), with the
// gVisor netstack originator (component/tsubasanetstack) as the fallback
// for servers without streams and for the TCP/TLS stream transport.
//
// tsubasa is source-available under the PolyForm Noncommercial License
// 1.0.0. This adapter is for personal, noncommercial use; exclude it from
// distributed builds with -tags no_tsubasa.

package outbound

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	stdlog "log"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/tsubasanetstack"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/streamconn"
)

const (
	defaultTsubasaMTU     = 1452
	defaultTsubasaKeepSec = 15
	defaultTsubasaTunIP   = "10.9.0.2"
	defaultTsubasaDNS     = "1.1.1.1"
	defaultTsubasaTunMTU  = 1420

	tsubasaUDPFlowIdle = 60 * time.Second
	tsubasaMaxUDPFlows = 256
)

var (
	// Limit concurrent Argon2id (~64 MiB) derivations across all Tsubasa instances.
	tsubasaPSKSem         = make(chan struct{}, 2)
	fakeTCPSupported      = func() bool { return runtime.GOOS == "linux" || runtime.GOOS == "windows" }
	autoInitialUDPTimeout = 10 * time.Second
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
	// Look is the wire camouflage: "" (as obfs says), "quic" (UDP), or
	// "tls" (faketcp/tcp). LookName is the server name the handshake asks
	// for. Server must match.
	Look     string `proxy:"look,omitempty"`
	LookName string `proxy:"look-name,omitempty"`

	MTU          int    `proxy:"mtu,omitempty"`
	Window       string `proxy:"window,omitempty"`
	Policy       string `proxy:"policy,omitempty"`
	Calibrate    *bool  `proxy:"calibrate,omitempty"`
	CC           bool   `proxy:"cc,omitempty"`
	Keepalive    int    `proxy:"keepalive,omitempty"` // seconds
	ConnWindow   string `proxy:"conn-window,omitempty"`
	MaxRate      string `proxy:"max-rate,omitempty"`
	Reorder      *bool  `proxy:"reorder,omitempty"`
	ReorderHold  string `proxy:"reorder-hold,omitempty"`
	ReorderDepth int    `proxy:"reorder-depth,omitempty"`
	Hop          string `proxy:"hop,omitempty"`

	// TunAddr is the inner source address for the netstack packet fallback
	// (IPv4 or "IPv4,IPv6", bare IP or CIDR). Defaults to 10.9.0.2.
	TunAddr string `proxy:"tun-addr,omitempty"`
	// DNS is the IPv4 resolver used through the tunnel in packet fallback
	// mode. Defaults to 1.1.1.1.
	DNS string `proxy:"dns,omitempty"`
}

// tsubasaLogWriter routes tsubasa relay logs through mihomo's debug logger.
type tsubasaLogWriter struct {
	name string
}

func (w *tsubasaLogWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimSpace(string(p)), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			log.Debugln("[Tsubasa](%s) %s", w.name, line)
		}
	}
	return len(p), nil
}

// tsubasaApp bridges the relay client's packet I/O to the netstack
// originator, as yamabiko's socks mode does: packets the originator
// emits are tunnelled, tunnelled replies are injected back. When the
// server takes streams, TCP/UDP bypass this and go as streams instead.
type tsubasaApp struct {
	ns   *tsubasanetstack.Originator
	q    chan []byte
	wake chan struct{}
	done <-chan struct{}

	mu    sync.Mutex
	timer *time.Timer
}

var _ relay.ReadWaker = (*tsubasaApp)(nil)

func (a *tsubasaApp) WakeRead() {
	if a.wake == nil {
		return
	}
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *tsubasaApp) resetTimer(d time.Duration) <-chan time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.timer == nil {
		a.timer = time.NewTimer(d)
	} else {
		if !a.timer.Stop() {
			select {
			case <-a.timer.C:
			default:
			}
		}
		a.timer.Reset(d)
	}
	return a.timer.C
}

func (a *tsubasaApp) ReadPacket() ([]byte, error) {
	select {
	case <-a.done:
		return nil, context.Canceled
	case p := <-a.q:
		return p, nil
	default:
	}

	tc := a.resetTimer(time.Second)
	select {
	case <-a.done:
		return nil, context.Canceled
	case p := <-a.q:
		return p, nil
	case <-a.wake:
		return nil, relay.ErrNoPacket
	case <-tc:
		return nil, relay.ErrNoPacket
	}
}

func (a *tsubasaApp) WritePacket(p []byte) error {
	a.ns.Inject(p)
	return nil
}

func (a *tsubasaApp) Close() error {
	a.mu.Lock()
	if a.timer != nil {
		a.timer.Stop()
	}
	a.mu.Unlock()
	return nil
}

// tsubasaSession is one running tunnel: a relay client (UDP/faketcp/auto)
// or stream client (tcp), plus the netstack originator behind it.
type tsubasaSession struct {
	ctx      context.Context
	cancel   context.CancelFunc
	started  chan struct{}
	startErr error // written strictly before close(started)

	udp       *relay.Client // nil on the tcp transport
	origin    *tsubasanetstack.Originator
	originEnd chan struct{} // closed when origin.Run exits
	app       *tsubasaApp
	closeOnce sync.Once
}

func (s *tsubasaSession) close() {
	s.closeOnce.Do(func() {
		s.cancel()
		if s.udp != nil {
			s.udp.Wait()
		}
		if s.originEnd != nil {
			<-s.originEnd
		}
		if s.app != nil {
			_ = s.app.Close()
		}
		if s.origin != nil {
			s.origin.Close()
		}
	})
}

func (s *tsubasaSession) dialTCP(ctx context.Context, addr string) (net.Conn, error) {
	if s.udp != nil && s.udp.StreamsAvailable() {
		conn, err := s.udp.OpenStream(addr)
		if err == nil {
			return conn, nil
		}
		if !errors.Is(err, relay.ErrNoStreams) {
			return nil, err
		}
	}
	return s.origin.DialContext(ctx, "tcp", addr)
}

func (s *tsubasaSession) usesDatagrams() bool {
	return s.udp != nil && s.udp.DatagramsAvailable()
}

func (s *tsubasaSession) openUDP(ctx context.Context, addr string) (relay.DatagramFlow, bool, error) {
	if s.usesDatagrams() {
		f, err := s.udp.OpenUDP(addr)
		if err == nil {
			return f, false, nil
		}
		if !errors.Is(err, relay.ErrNoStreams) {
			return nil, false, err
		}
	}
	// Packet mode: a connected UDP socket inside the tunnel.
	conn, err := s.origin.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, false, err
	}
	return &tsubasaConnFlow{conn: conn}, true, nil
}

// tsubasaConnFlow adapts a connected UDP net.Conn to relay.DatagramFlow.
type tsubasaConnFlow struct {
	conn net.Conn
	buf  []byte
}

func (f *tsubasaConnFlow) SendDatagram(p []byte) error {
	_, err := f.conn.Write(p)
	return err
}
func (f *tsubasaConnFlow) ReadDatagram() ([]byte, error) {
	if f.buf == nil {
		f.buf = make([]byte, 65535)
	}
	n, err := f.conn.Read(f.buf)
	if err != nil {
		return nil, err
	}
	out := make([]byte, n)
	copy(out, f.buf[:n])
	return out, nil
}
func (f *tsubasaConnFlow) SetReadDeadline(t time.Time) error {
	return f.conn.SetReadDeadline(t)
}
func (f *tsubasaConnFlow) SetWriteDeadline(t time.Time) error {
	return f.conn.SetWriteDeadline(t)
}
func (f *tsubasaConnFlow) Close() error { return f.conn.Close() }

type Tsubasa struct {
	*Base
	option TsubasaOption

	tunAddr  netip.Addr
	tunAddr6 netip.Addr
	dnsAddr  netip.Addr

	ctx    context.Context
	cancel context.CancelFunc
	idle   *idleCloser

	pskMu sync.Mutex
	psk   []byte

	mu      sync.Mutex
	session *tsubasaSession
	closed  bool
}

func parseTunAddrEntry(raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, errors.New("empty address")
	}
	var addr netip.Addr
	if strings.Contains(raw, "/") {
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Addr{}, err
		}
		addr = pfx.Addr()
	} else {
		var err error
		addr, err = netip.ParseAddr(raw)
		if err != nil {
			return netip.Addr{}, err
		}
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("address %q must be a usable unicast IP", raw)
	}
	return addr, nil
}

func parseTunAddrs(raw string) (v4, v6 netip.Addr, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.MustParseAddr(defaultTsubasaTunIP), netip.Addr{}, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 2 {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("tsubasa: tun-addr %q: expected IPv4 or IPv4,IPv6", raw)
	}
	v4, err = parseTunAddrEntry(parts[0])
	if err != nil {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("tsubasa: tun-addr: %w", err)
	}
	if !v4.Is4() {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("tsubasa: tun-addr %q: first address must be IPv4", raw)
	}
	if len(parts) == 2 {
		v6, err = parseTunAddrEntry(parts[1])
		if err != nil {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("tsubasa: tun-addr IPv6: %w", err)
		}
		if !v6.Is6() {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("tsubasa: tun-addr %q: second address must be IPv6", raw)
		}
	}
	return v4, v6, nil
}

func parseDNSAddr(raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.MustParseAddr(defaultTsubasaDNS), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("tsubasa: dns %q: %w", raw, err)
	}
	addr = addr.Unmap()
	if !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("tsubasa: dns %q must be a usable IPv4 unicast address", raw)
	}
	return addr, nil
}

func (o TsubasaOption) relayConfig(psk []byte) (relay.Config, error) {
	win, err := relay.ParseWindowIPTotal(o.Window)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: window: %w", err)
	}
	pol, err := relay.ParsePolicy(o.Policy)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: policy: %w", err)
	}
	connWin, err := relay.ParseConnWindow(o.ConnWindow)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: conn-window: %w", err)
	}
	maxRate, err := relay.ParseRate(o.MaxRate)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: max-rate: %w", err)
	}
	var reorderHold time.Duration
	if raw := strings.TrimSpace(o.ReorderHold); raw != "" {
		reorderHold, err = time.ParseDuration(raw)
		if err != nil {
			return relay.Config{}, fmt.Errorf("tsubasa: reorder-hold: %w", err)
		}
		if reorderHold < 0 {
			return relay.Config{}, errors.New("tsubasa: reorder-hold must not be negative")
		}
	}
	var hop time.Duration
	if raw := strings.TrimSpace(o.Hop); raw != "" {
		hop, err = time.ParseDuration(raw)
		if err != nil {
			return relay.Config{}, fmt.Errorf("tsubasa: hop: %w", err)
		}
		if hop < 0 {
			return relay.Config{}, errors.New("tsubasa: hop must not be negative")
		}
	}
	var inner []netip.Prefix
	if strings.TrimSpace(o.TunAddr) != "" {
		v4, v6, err := parseTunAddrs(o.TunAddr)
		if err != nil {
			return relay.Config{}, err
		}
		inner = append(inner, netip.PrefixFrom(v4, v4.BitLen()))
		if v6.IsValid() {
			inner = append(inner, netip.PrefixFrom(v6, v6.BitLen()))
		}
	}
	mtu := o.MTU
	if mtu == 0 {
		mtu = defaultTsubasaMTU
	}
	calibrate := true
	if o.Calibrate != nil {
		calibrate = *o.Calibrate
	}
	reorder := true
	if o.Reorder != nil {
		reorder = *o.Reorder
	}
	cfg := relay.Config{
		PSK:       psk,
		Win:       win,
		MaxWire:   mtu,
		Policy:    pol,
		Calibrate: calibrate,
		FEC: relay.FECConfig{
			Enabled: o.FEC,
			MaxGen:  16,
			HARQ:    true,
		},
		CC:           o.CC,
		Inner:        inner,
		Obfs:         o.Obfs,
		ObfsPrefix:   o.ObfsPrefix,
		Look:         o.Look,
		LookName:     o.LookName,
		Reorder:      reorder,
		ReorderHold:  reorderHold,
		ReorderDepth: o.ReorderDepth,
		Paths:        o.Paths,
		Hop:          hop,
		ConnWindow:   connWin,
		MaxRate:      maxRate,
	}
	cfg.Measure = cfg.CC
	if cfg.Obfs && cfg.ObfsPrefix == "" {
		cfg.ObfsPrefix = "none"
	}
	if o.Transport != "tcp" {
		cfg.Transport = o.Transport
	}
	return cfg, nil
}

func NewTsubasa(option TsubasaOption) (*Tsubasa, error) {
	if option.Server == "" {
		return nil, errors.New("tsubasa: server is required")
	}
	if option.Port < 1 || option.Port > 65535 {
		return nil, fmt.Errorf("tsubasa: port %d out of range 1..65535", option.Port)
	}
	if option.Password == "" {
		return nil, errors.New("tsubasa: password is required")
	}
	switch option.Transport {
	case "", "udp", "faketcp", "auto", "tcp":
	default:
		return nil, fmt.Errorf("tsubasa: transport %q: want udp|faketcp|auto|tcp", option.Transport)
	}
	if option.DialerProxy != "" && option.Transport != "tcp" {
		return nil, errors.New("tsubasa: dialer-proxy is only supported with transport: tcp")
	}
	if option.TCPInsecure && option.TCPSNI == "" {
		return nil, errors.New("tsubasa: tcp-insecure requires tcp-sni")
	}
	if option.Keepalive < 0 {
		return nil, errors.New("tsubasa: keepalive must not be negative")
	}
	if option.MTU < 0 {
		return nil, errors.New("tsubasa: mtu must not be negative")
	}
	if option.Paths < 0 {
		return nil, errors.New("tsubasa: paths must not be negative")
	}
	if option.ReorderDepth < 0 {
		return nil, errors.New("tsubasa: reorder-depth must not be negative")
	}
	if option.Transport == "faketcp" || option.Transport == "auto" {
		if !fakeTCPSupported() {
			return nil, fmt.Errorf("tsubasa: transport %q is only supported on Linux and Windows", option.Transport)
		}
		if option.Interface != "" || option.RoutingMark != 0 {
			return nil, fmt.Errorf("tsubasa: transport %q does not support interface-name or routing-mark", option.Transport)
		}
	}
	if option.Transport == "tcp" {
		switch {
		case option.FEC:
			return nil, errors.New("tsubasa: fec is not supported with transport: tcp")
		case option.Obfs || option.ObfsPrefix != "":
			return nil, errors.New("tsubasa: obfs/obfs-prefix is not supported with transport: tcp")
		case option.CC:
			return nil, errors.New("tsubasa: cc is not supported with transport: tcp")
		case option.Paths > 1:
			return nil, errors.New("tsubasa: paths > 1 is not supported with transport: tcp")
		case option.MTU != 0:
			return nil, errors.New("tsubasa: mtu is not supported with transport: tcp")
		case option.Window != "":
			return nil, errors.New("tsubasa: window is not supported with transport: tcp")
		case option.Policy != "":
			return nil, errors.New("tsubasa: policy is not supported with transport: tcp")
		case option.Calibrate != nil:
			return nil, errors.New("tsubasa: calibrate is not supported with transport: tcp")
		case option.Keepalive != 0:
			return nil, errors.New("tsubasa: keepalive is not supported with transport: tcp")
		case option.ConnWindow != "":
			return nil, errors.New("tsubasa: conn-window is not supported with transport: tcp")
		case option.MaxRate != "":
			return nil, errors.New("tsubasa: max-rate is not supported with transport: tcp")
		case option.Reorder != nil:
			return nil, errors.New("tsubasa: reorder is not supported with transport: tcp")
		case option.ReorderHold != "":
			return nil, errors.New("tsubasa: reorder-hold is not supported with transport: tcp")
		case option.ReorderDepth != 0:
			return nil, errors.New("tsubasa: reorder-depth is not supported with transport: tcp")
		case option.Hop != "":
			return nil, errors.New("tsubasa: hop is not supported with transport: tcp")
		case option.Look == "quic":
			return nil, errors.New("tsubasa: look \"quic\" is not supported with transport: tcp")
		}
	}
	tunAddr, tunAddr6, err := parseTunAddrs(option.TunAddr)
	if err != nil {
		return nil, err
	}
	dnsAddr, err := parseDNSAddr(option.DNS)
	if err != nil {
		return nil, err
	}
	if option.Look != "" && option.LookName == "" {
		return nil, errors.New("tsubasa: look requires look-name")
	}
	if option.Look == "tls" && option.Transport != "faketcp" && option.Transport != "tcp" {
		return nil, fmt.Errorf("tsubasa: look %q requires transport faketcp or tcp", option.Look)
	}

	var dummyPSK [crypto.PSKSize]byte
	cfg, err := option.relayConfig(dummyPSK[:])
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("tsubasa: %w", err)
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
		option:   option,
		tunAddr:  tunAddr,
		tunAddr6: tunAddr6,
		dnsAddr:  dnsAddr,
		ctx:      ctx,
		cancel:   cancel,
	}
	t.idle = newIdleCloser(quicIdleTimeout, t.closeIdleSession)
	t.dialer = option.NewDialer(t.DialOptions())
	return t, nil
}

func (t *Tsubasa) ensurePSK(ctx context.Context) ([]byte, error) {
	t.pskMu.Lock()
	if t.psk != nil {
		psk := t.psk
		t.pskMu.Unlock()
		return psk, nil
	}
	t.pskMu.Unlock()

	select {
	case tsubasaPSKSem <- struct{}{}:
		defer func() { <-tsubasaPSKSem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	t.pskMu.Lock()
	if t.psk != nil {
		psk := t.psk
		t.pskMu.Unlock()
		return psk, nil
	}
	t.pskMu.Unlock()

	// DerivePSK is Argon2id with 64 MiB by design; yamabiko derives
	// the same way (pskFor), so the password matches the server's.
	derived := crypto.DerivePSK(t.option.Password)

	t.pskMu.Lock()
	if t.psk == nil {
		t.psk = derived
	}
	psk := t.psk
	t.pskMu.Unlock()
	return psk, nil
}

func (t *Tsubasa) startedSession() *tsubasaSession {
	t.mu.Lock()
	s := t.session
	t.mu.Unlock()
	if s == nil {
		return nil
	}
	select {
	case <-s.started:
		if s.startErr != nil {
			return nil
		}
		return s
	default:
		return nil
	}
}

func (t *Tsubasa) resolveUDPWithSession(ctx context.Context, s *tsubasaSession, metadata *C.Metadata) error {
	if metadata.Resolved() || metadata.Host == "" {
		return nil
	}
	if s != nil && !s.usesDatagrams() {
		ip, err := s.origin.ResolveIP(ctx, metadata.Host)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		metadata.DstIP = ip
		return nil
	}
	return t.Base.ResolveUDP(ctx, metadata)
}

func (t *Tsubasa) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	if metadata.Resolved() || metadata.Host == "" {
		return nil
	}
	s := t.startedSession()
	if s == nil && t.option.Transport == "tcp" {
		t.idle.acquire()
		defer t.idle.release()
		var err error
		s, err = t.ensureClient(ctx)
		if err != nil {
			return err
		}
	}
	return t.resolveUDPWithSession(ctx, s, metadata)
}

func (t *Tsubasa) dropSession(s *tsubasaSession) {
	t.mu.Lock()
	if t.session == s {
		t.session = nil
	}
	t.mu.Unlock()
}

func (t *Tsubasa) closeIdleSession() {
	t.mu.Lock()
	s := t.session
	t.session = nil
	t.mu.Unlock()
	if s != nil {
		s.cancel()
	}
}

// ensureClient starts the tunnel on first use and waits for the handshake.
// Each attempt owns its own tsubasaSession and context so concurrent callers
// never observe a cleared startErr or leak a failed netstack.
func (t *Tsubasa) ensureClient(ctx context.Context) (*tsubasaSession, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, errors.New("tsubasa: outbound closed")
	}
	s := t.session
	if s == nil {
		sCtx, sCancel := context.WithCancel(t.ctx)
		s = &tsubasaSession{
			ctx:     sCtx,
			cancel:  sCancel,
			started: make(chan struct{}),
		}
		t.session = s
		t.mu.Unlock()
		go t.initAndStart(s)
	} else {
		t.mu.Unlock()
	}

	select {
	case <-s.started:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.ctx.Done():
		return nil, errors.New("tsubasa: outbound closed")
	}
	if s.startErr != nil {
		return nil, fmt.Errorf("tsubasa: %w", s.startErr)
	}
	return s, nil
}

func (t *Tsubasa) initAndStart(s *tsubasaSession) {
	opt := t.option
	var err error

	fail := func(startErr error) {
		s.startErr = startErr
		t.dropSession(s)
		close(s.started)
		s.close()
	}

	psk, err := t.ensurePSK(s.ctx)
	if err != nil {
		fail(err)
		return
	}
	cfg, err := opt.relayConfig(psk)
	if err != nil {
		fail(err)
		return
	}
	cfg.Logger = stdlog.New(&tsubasaLogWriter{name: t.Name()}, "", 0)

	// The netstack originator carries IP packets when streams are not
	// available.
	q := make(chan []byte, 512)
	origin, err := tsubasanetstack.NewOriginator(defaultTsubasaTunMTU, t.tunAddr, t.dnsAddr, func(p []byte) error {
		select {
		case q <- append([]byte(nil), p...):
		default: // drop on overflow rather than stall the stack
		}
		return nil
	})
	if err != nil {
		fail(fmt.Errorf("netstack: %w", err))
		return
	}
	if t.tunAddr6.IsValid() {
		if err := origin.AddAddress(t.tunAddr6); err != nil {
			origin.Close()
			fail(fmt.Errorf("netstack ipv6: %w", err))
			return
		}
	}
	s.origin = origin
	s.originEnd = make(chan struct{})
	go func() {
		defer close(s.originEnd)
		origin.Run(s.ctx)
	}()

	app := &tsubasaApp{ns: origin, q: q, wake: make(chan struct{}, 1), done: s.ctx.Done()}
	s.app = app

	if opt.Transport == "tcp" {
		var tlsConf *tls.Config
		if sni := opt.TCPSNI; sni != "" {
			tlsConf = streamconn.ClientTLSConfig(sni, opt.TCPInsecure)
		}
		dialFn := func(dctx context.Context) (net.Conn, error) {
			c, derr := t.dialer.DialContext(dctx, "tcp", t.Addr())
			if derr != nil {
				return nil, derr
			}
			if tlsConf == nil {
				return c, nil
			}
			tc := tls.Client(c, tlsConf)
			if herr := tc.HandshakeContext(dctx); herr != nil {
				_ = c.Close()
				return nil, herr
			}
			return tc, nil
		}
		sc := relay.NewStreamPacketClient(app, dialFn, cfg)
		err = sc.Start(s.ctx)
	} else {
		udpAddr, rerr := resolveUDPAddr(s.ctx, "udp", t.Addr(), t.prefer)
		if rerr != nil {
			fail(fmt.Errorf("resolve server: %w", rerr))
			return
		}
		if opt.Transport == "faketcp" || opt.Transport == "auto" {
			if !udpAddr.AddrPort().Addr().Unmap().Is4() {
				fail(fmt.Errorf("transport %q requires an IPv4 server address", opt.Transport))
				return
			}
			if dialer.DefaultSocketHook != nil || dialer.DefaultInterface.Load() != "" || dialer.DefaultRoutingMark.Load() != 0 {
				fail(fmt.Errorf("transport %q does not support global socket hook, default interface, or default routing mark", opt.Transport))
				return
			}
		}
		cfg.Control = dialer.NewSocketControl(udpAddr.AddrPort().Addr(), t.DialOptions()...)
		keepalive := time.Duration(opt.Keepalive) * time.Second
		if opt.Keepalive == 0 {
			keepalive = defaultTsubasaKeepSec * time.Second
		}
		uc := relay.NewPacketClient(app, []*net.UDPAddr{udpAddr}, cfg, keepalive)
		s.udp = uc
		if opt.Transport == "auto" {
			udpCtx, udpCancel := context.WithCancel(s.ctx)
			errCh := make(chan error, 1)
			go func() {
				errCh <- uc.Start(udpCtx)
			}()
			timer := time.NewTimer(autoInitialUDPTimeout)
			select {
			case err = <-errCh:
				timer.Stop()
				udpCancel()
			case <-s.ctx.Done():
				timer.Stop()
				udpCancel()
				<-errCh
				uc.Wait()
				fail(s.ctx.Err())
				return
			case <-timer.C:
				udpCancel()
				<-errCh
				uc.Wait()
				log.Debugln("[Tsubasa](%s) initial UDP handshake timed out after %s; falling back to faketcp", t.Name(), autoInitialUDPTimeout)
				fbCfg := cfg
				fbCfg.Transport = "faketcp"
				fc := relay.NewPacketClient(app, []*net.UDPAddr{udpAddr}, fbCfg, keepalive)
				s.udp = fc
				err = fc.Start(s.ctx)
			}
		} else {
			err = uc.Start(s.ctx)
		}
	}

	if err != nil {
		fail(err)
		return
	}
	close(s.started)
	<-s.ctx.Done()
	s.close()
}

func (t *Tsubasa) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	t.idle.acquire()
	client, err := t.ensureClient(ctx)
	if err != nil {
		t.idle.release()
		return nil, err
	}
	// With streams, the hostname is sent as-is and resolved by the
	// exit, like yamabiko's stream dialer; without, the netstack
	// resolves through the tunnel.
	conn, err := client.dialTCP(ctx, metadata.RemoteAddress())
	if err != nil {
		t.idle.release()
		return nil, err
	}
	return NewConn(t.idle.trackConn(conn), t), nil
}

func (t *Tsubasa) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	t.idle.acquire()
	client, err := t.ensureClient(ctx)
	if err != nil {
		t.idle.release()
		return nil, err
	}
	if err := t.resolveUDPWithSession(ctx, client, metadata); err != nil {
		t.idle.release()
		return nil, err
	}
	pcCtx, pcCancel := context.WithCancel(t.ctx)
	pc := newTsubasaPacketConn(pcCtx, pcCancel, client)
	return NewPacketConn(t.idle.trackPacketConn(pc), t), nil
}

func (t *Tsubasa) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

func (t *Tsubasa) CloseIdle() {
	t.idle.closeIdle()
}

func (t *Tsubasa) Close() error {
	t.mu.Lock()
	t.closed = true
	s := t.session
	t.session = nil
	t.mu.Unlock()
	t.idle.closeIdle()
	t.cancel()
	if s != nil {
		<-s.started
		s.close()
	}
	return nil
}

type tsubasaFlowEntry struct {
	key        string
	flow       relay.DatagramFlow
	packetMode bool
	lastActive atomic.Int64
	closeOnce  sync.Once
}

func (e *tsubasaFlowEntry) touch() {
	e.lastActive.Store(time.Now().UnixNano())
}

func (e *tsubasaFlowEntry) close() {
	e.closeOnce.Do(func() {
		_ = e.flow.Close()
	})
}

// tsubasaPacketConn adapts per-target datagram flows to net.PacketConn:
// WriteTo opens (or reuses) a flow to that target, ReadFrom multiplexes
// the flows' replies.
type tsubasaPacketConn struct {
	ctx        context.Context
	cancel     context.CancelFunc
	stopParent func() bool
	client     *tsubasaSession

	flowIdle time.Duration
	maxFlows int

	mu     sync.Mutex
	flows  map[string]*tsubasaFlowEntry
	closed bool

	recv chan tsubasaDatagram
	done chan struct{}

	readDeadlineMu sync.Mutex
	readDeadline   time.Time
	deadlineCh     chan struct{}

	writeDeadlineMu sync.Mutex
	writeDeadline   time.Time
}

type tsubasaDatagram struct {
	data []byte
	addr net.Addr
}

func newTsubasaPacketConn(ctx context.Context, cancel context.CancelFunc, client *tsubasaSession) *tsubasaPacketConn {
	pc := &tsubasaPacketConn{
		ctx:        ctx,
		cancel:     cancel,
		client:     client,
		flows:      make(map[string]*tsubasaFlowEntry),
		recv:       make(chan tsubasaDatagram, 64),
		done:       make(chan struct{}),
		deadlineCh: make(chan struct{}),
		flowIdle:   tsubasaUDPFlowIdle,
		maxFlows:   tsubasaMaxUDPFlows,
	}
	if ctx != nil {
		pc.stopParent = context.AfterFunc(ctx, func() {
			_ = pc.Close()
		})
	}
	return pc
}

func (pc *tsubasaPacketConn) flowFor(ctx context.Context, addr net.Addr) (*tsubasaFlowEntry, error) {
	key := addr.String()
	pc.mu.Lock()
	if pc.closed {
		pc.mu.Unlock()
		return nil, net.ErrClosed
	}
	if e, ok := pc.flows[key]; ok {
		e.touch()
		pc.mu.Unlock()
		return e, nil
	}
	pc.mu.Unlock()

	f, packetMode, err := pc.client.openUDP(ctx, key)
	if err != nil {
		return nil, err
	}
	e := &tsubasaFlowEntry{
		key:        key,
		flow:       f,
		packetMode: packetMode,
	}
	e.touch()

	pc.mu.Lock()
	if pc.closed {
		pc.mu.Unlock()
		e.close()
		return nil, net.ErrClosed
	}
	if existing, ok := pc.flows[key]; ok {
		existing.touch()
		pc.mu.Unlock()
		e.close()
		return existing, nil
	}
	var evict *tsubasaFlowEntry
	if pc.maxFlows > 0 && len(pc.flows) >= pc.maxFlows {
		var oldest *tsubasaFlowEntry
		for _, cur := range pc.flows {
			if oldest == nil || cur.lastActive.Load() < oldest.lastActive.Load() {
				oldest = cur
			}
		}
		if oldest != nil {
			delete(pc.flows, oldest.key)
			evict = oldest
		}
	}
	pc.flows[key] = e
	pc.mu.Unlock()

	if evict != nil {
		evict.close()
	}
	go pc.pump(e, addr)
	return e, nil
}

func (pc *tsubasaPacketConn) pump(e *tsubasaFlowEntry, addr net.Addr) {
	defer func() {
		pc.mu.Lock()
		if pc.flows[e.key] == e {
			delete(pc.flows, e.key)
		}
		pc.mu.Unlock()
		e.close()
	}()
	for {
		if e.packetMode && pc.flowIdle > 0 {
			_ = e.flow.SetReadDeadline(time.Now().Add(pc.flowIdle))
		}
		data, err := e.flow.ReadDatagram()
		if err != nil {
			if e.packetMode && pc.flowIdle > 0 {
				var ne net.Error
				if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
					select {
					case <-pc.done:
						return
					default:
					}
					if time.Since(time.Unix(0, e.lastActive.Load())) < pc.flowIdle {
						continue
					}
				}
			}
			return
		}
		e.touch()
		select {
		case pc.recv <- tsubasaDatagram{data: data, addr: addr}:
		case <-pc.done:
			return
		}
	}
}

func (pc *tsubasaPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		select {
		case <-pc.done:
			return 0, nil, net.ErrClosed
		default:
		}
		pc.readDeadlineMu.Lock()
		deadline := pc.readDeadline
		wake := pc.deadlineCh
		pc.readDeadlineMu.Unlock()

		var timeout <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timeout = timer.C
		}
		select {
		case dg := <-pc.recv:
			if timer != nil {
				timer.Stop()
			}
			return copy(p, dg.data), dg.addr, nil
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-pc.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		}
	}
}

func (pc *tsubasaPacketConn) getWriteDeadline() time.Time {
	pc.writeDeadlineMu.Lock()
	defer pc.writeDeadlineMu.Unlock()
	return pc.writeDeadline
}

func (pc *tsubasaPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-pc.done:
		return 0, net.ErrClosed
	default:
	}
	wd := pc.getWriteDeadline()
	if !wd.IsZero() && !time.Now().Before(wd) {
		return 0, os.ErrDeadlineExceeded
	}
	wctx := pc.ctx
	var cancel context.CancelFunc
	if !wd.IsZero() {
		wctx, cancel = context.WithDeadline(pc.ctx, wd)
		defer cancel()
	}
	e, err := pc.flowFor(wctx, addr)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && !wd.IsZero() {
			return 0, os.ErrDeadlineExceeded
		}
		select {
		case <-pc.done:
			return 0, net.ErrClosed
		default:
		}
		return 0, err
	}
	e.touch()
	if setter, ok := e.flow.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = setter.SetWriteDeadline(wd)
	}
	if err := e.flow.SendDatagram(p); err != nil {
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
	entries := make([]*tsubasaFlowEntry, 0, len(pc.flows))
	for _, e := range pc.flows {
		entries = append(entries, e)
	}
	pc.flows = make(map[string]*tsubasaFlowEntry)
	stopParent := pc.stopParent
	pc.stopParent = nil
	pc.mu.Unlock()
	if stopParent != nil {
		stopParent()
	}
	if pc.cancel != nil {
		pc.cancel()
	}
	close(pc.done)
	for _, e := range entries {
		e.close()
	}
	return nil
}

func (pc *tsubasaPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (pc *tsubasaPacketConn) SetDeadline(t time.Time) error {
	rerr := pc.SetReadDeadline(t)
	werr := pc.SetWriteDeadline(t)
	if rerr != nil {
		return rerr
	}
	return werr
}

func (pc *tsubasaPacketConn) SetReadDeadline(t time.Time) error {
	pc.readDeadlineMu.Lock()
	pc.readDeadline = t
	close(pc.deadlineCh)
	pc.deadlineCh = make(chan struct{})
	pc.readDeadlineMu.Unlock()
	return nil
}

func (pc *tsubasaPacketConn) SetWriteDeadline(t time.Time) error {
	pc.writeDeadlineMu.Lock()
	pc.writeDeadline = t
	pc.writeDeadlineMu.Unlock()

	pc.mu.Lock()
	entries := make([]*tsubasaFlowEntry, 0, len(pc.flows))
	for _, e := range pc.flows {
		entries = append(entries, e)
	}
	pc.mu.Unlock()
	for _, e := range entries {
		if setter, ok := e.flow.(interface{ SetWriteDeadline(time.Time) error }); ok {
			_ = setter.SetWriteDeadline(t)
		}
	}
	return nil
}
