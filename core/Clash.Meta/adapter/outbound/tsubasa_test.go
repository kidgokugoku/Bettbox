//go:build !no_tsubasa

package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/metacubex/mihomo/component/tsubasanetstack"
	C "github.com/metacubex/mihomo/constant"
)

type fakeFlow struct {
	mu            sync.Mutex
	recv          chan []byte
	eof           chan struct{}
	eofOnce       sync.Once
	sent          [][]byte
	closeOnce     sync.Once
	closed        atomic.Int32
	readDeadline  atomic.Int64
	writeDeadline atomic.Int64
	deadlineWake  chan struct{}
}

func newFakeFlow() *fakeFlow {
	return &fakeFlow{
		recv:         make(chan []byte, 4),
		eof:          make(chan struct{}),
		deadlineWake: make(chan struct{}, 4),
	}
}

func (f *fakeFlow) simulateEOF() {
	f.eofOnce.Do(func() { close(f.eof) })
}

func (f *fakeFlow) SendDatagram(p []byte) error {
	wd := f.writeDeadline.Load()
	if wd > 0 && !time.Now().Before(time.Unix(0, wd)) {
		return os.ErrDeadlineExceeded
	}
	f.mu.Lock()
	f.sent = append(f.sent, append([]byte(nil), p...))
	f.mu.Unlock()
	select {
	case f.recv <- append([]byte("echo:"), p...):
	default:
	}
	return nil
}

func (f *fakeFlow) ReadDatagram() ([]byte, error) {
	for {
		rd := f.readDeadline.Load()
		var timeout <-chan time.Time
		var timer *time.Timer
		if rd > 0 {
			d := time.Until(time.Unix(0, rd))
			if d <= 0 {
				return nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timeout = timer.C
		}
		select {
		case p, ok := <-f.recv:
			if timer != nil {
				timer.Stop()
			}
			if !ok {
				return nil, errors.New("closed")
			}
			return p, nil
		case <-f.eof:
			if timer != nil {
				timer.Stop()
			}
			return nil, errors.New("eof")
		case <-timeout:
			return nil, os.ErrDeadlineExceeded
		case <-f.deadlineWake:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (f *fakeFlow) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		f.readDeadline.Store(0)
	} else {
		f.readDeadline.Store(t.UnixNano())
	}
	select {
	case f.deadlineWake <- struct{}{}:
	default:
	}
	return nil
}

func (f *fakeFlow) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		f.writeDeadline.Store(0)
	} else {
		f.writeDeadline.Store(t.UnixNano())
	}
	return nil
}

func (f *fakeFlow) Close() error {
	f.closeOnce.Do(func() {
		f.closed.Add(1)
		close(f.recv)
	})
	return nil
}

func TestTsubasaPacketConnFlowsAndDeadlineWake(t *testing.T) {
	callerCtx, callerCancel := context.WithCancel(context.Background())
	pcCtx, pcCancel := context.WithCancel(context.Background())
	callerCancel()

	pc := newTsubasaPacketConn(pcCtx, pcCancel, &tsubasaSession{})
	if callerCtx.Err() == nil || pc.ctx.Err() != nil {
		t.Fatal("packetConn ctx should not be tied to caller dial ctx")
	}

	addr := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
	flow := newFakeFlow()
	entry := &tsubasaFlowEntry{key: addr.String(), flow: flow}
	entry.touch()
	pc.flows[addr.String()] = entry
	go pc.pump(entry, addr)

	if _, err := pc.WriteTo([]byte("ping"), addr); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "echo:ping" || from.String() != addr.String() {
		t.Fatalf("got %q from %v", buf[:n], from)
	}

	// Verify SetReadDeadline wakes a blocked ReadFrom immediately.
	pc.SetReadDeadline(time.Now().Add(10 * time.Second))
	errCh := make(chan error, 1)
	go func() {
		_, _, rerr := pc.ReadFrom(buf)
		errCh <- rerr
	}()
	time.Sleep(30 * time.Millisecond)
	pc.SetReadDeadline(time.Now())
	select {
	case err := <-errCh:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected deadline exceeded, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SetReadDeadline did not wake blocked ReadFrom")
	}

	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	if pc.ctx.Err() == nil {
		t.Fatal("expected packetConn ctx canceled on Close")
	}
	if _, _, err := pc.ReadFrom(buf); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after close, got %v", err)
	}
	var _ relay.DatagramFlow = flow
}

func TestNewTsubasaValidation(t *testing.T) {
	base := func(mod func(*TsubasaOption)) TsubasaOption {
		o := TsubasaOption{
			Name:     "x",
			Server:   "127.0.0.1",
			Port:     15300,
			Password: "p",
			UDP:      true,
		}
		if mod != nil {
			mod(&o)
		}
		return o
	}

	invalid := []struct {
		name string
		opt  TsubasaOption
	}{
		{"missing server", base(func(o *TsubasaOption) { o.Server = "" })},
		{"zero port", base(func(o *TsubasaOption) { o.Port = 0 })},
		{"port too high", base(func(o *TsubasaOption) { o.Port = 65536 })},
		{"missing password", base(func(o *TsubasaOption) { o.Password = "" })},
		{"bad transport", base(func(o *TsubasaOption) { o.Transport = "bogus" })},
		{"dialer-proxy on udp", base(func(o *TsubasaOption) { o.DialerProxy = "hop" })},
		{"tcp-insecure without sni", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.TCPInsecure = true })},
		{"negative keepalive", base(func(o *TsubasaOption) { o.Keepalive = -1 })},
		{"negative mtu", base(func(o *TsubasaOption) { o.MTU = -1 })},
		{"negative paths", base(func(o *TsubasaOption) { o.Paths = -1 })},
		{"paths on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.Paths = 2 })},
		{"fec on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.FEC = true })},
		{"obfs on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.Obfs = true })},
		{"obfs-prefix on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.ObfsPrefix = "tls" })},
		{"cc on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.CC = true })},
		{"mtu on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.MTU = 1300 })},
		{"window on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.Window = "300-500" })},
		{"policy on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.Policy = "auto" })},
		{"calibrate on tcp", base(func(o *TsubasaOption) { b := false; o.Transport = "tcp"; o.Calibrate = &b })},
		{"keepalive on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.Keepalive = 10 })},
		{"bad conn-window unit", base(func(o *TsubasaOption) { o.ConnWindow = "64" })},
		{"conn-window too small", base(func(o *TsubasaOption) { o.ConnWindow = "128K" })},
		{"negative conn-window", base(func(o *TsubasaOption) { o.ConnWindow = "-1M" })},
		{"bad max-rate unit", base(func(o *TsubasaOption) { o.MaxRate = "100" })},
		{"negative max-rate", base(func(o *TsubasaOption) { o.MaxRate = "-10M" })},
		{"bad reorder-hold", base(func(o *TsubasaOption) { o.ReorderHold = "bogus" })},
		{"negative reorder-hold", base(func(o *TsubasaOption) { o.ReorderHold = "-5ms" })},
		{"negative reorder-depth", base(func(o *TsubasaOption) { o.ReorderDepth = -1 })},
		{"excessive reorder-depth", base(func(o *TsubasaOption) { o.ReorderDepth = 65537 })},
		{"bad hop", base(func(o *TsubasaOption) { o.Hop = "bogus" })},
		{"negative hop", base(func(o *TsubasaOption) { o.Hop = "-1s" })},
		{"conn-window on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.ConnWindow = "64M" })},
		{"max-rate on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.MaxRate = "100M" })},
		{"reorder on tcp", base(func(o *TsubasaOption) { b := false; o.Transport = "tcp"; o.Reorder = &b })},
		{"reorder-hold on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.ReorderHold = "30ms" })},
		{"reorder-depth on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.ReorderDepth = 512 })},
		{"hop on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.Hop = "10m" })},
		{"look quic on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.Look = "quic"; o.LookName = "example.com" })},
		{"paths on faketcp", base(func(o *TsubasaOption) { o.Transport = "faketcp"; o.Paths = 2 })},
		{"obfs and look", base(func(o *TsubasaOption) { o.Obfs = true; o.Look = "quic"; o.LookName = "example.com" })},
		{"look without name", base(func(o *TsubasaOption) { o.Look = "quic" })},
		{"look tls on udp", base(func(o *TsubasaOption) { o.Look = "tls"; o.LookName = "example.com" })},
		{"bad tun-addr", base(func(o *TsubasaOption) { o.TunAddr = "not-an-ip" })},
		{"ipv6-only tun-addr", base(func(o *TsubasaOption) { o.TunAddr = "fd00::2/64" })},
		{"bad dns", base(func(o *TsubasaOption) { o.DNS = "fd00::1" })},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewTsubasa(tc.opt); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	valid := []struct {
		name string
		opt  TsubasaOption
	}{
		{"default udp", base(nil)},
		{"bare tun-addr", base(func(o *TsubasaOption) { o.TunAddr = "10.211.76.2" })},
		{"dual cidr tun-addr", base(func(o *TsubasaOption) { o.TunAddr = "10.211.76.2/24,fd00::2/64"; o.DNS = "8.8.8.8" })},
		{"v310 udp options", base(func(o *TsubasaOption) {
			b := false
			o.ConnWindow = "64M"
			o.MaxRate = "100M"
			o.Reorder = &b
			o.ReorderHold = "30ms"
			o.ReorderDepth = 512
			o.Hop = "10m"
		})},
		{"tcp with dialer-proxy and tls look", base(func(o *TsubasaOption) {
			o.Transport = "tcp"
			o.DialerProxy = "hop"
			o.Look = "tls"
			o.LookName = "example.com"
		})},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			adapter, err := NewTsubasa(tc.opt)
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if adapter.Type().String() != "Tsubasa" || !adapter.SupportUDP() {
				t.Fatalf("type=%v udp=%v", adapter.Type(), adapter.SupportUDP())
			}
			_ = adapter.Close()
		})
	}
}

func TestTsubasaRelayConfig310(t *testing.T) {
	psk := make([]byte, 32)
	reorderFalse := false

	t.Run("empty tun-addr leaves Inner empty and defaults reorder true", func(t *testing.T) {
		cfg, err := (TsubasaOption{Password: "p"}).relayConfig(psk)
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Inner) != 0 {
			t.Fatalf("expected empty Inner, got %v", cfg.Inner)
		}
		if !cfg.Reorder {
			t.Fatal("expected Reorder default true")
		}
	})

	t.Run("ipv4 tun-addr and new fields propagate", func(t *testing.T) {
		cfg, err := (TsubasaOption{
			Password:     "p",
			TunAddr:      "10.211.76.2/24",
			ConnWindow:   "64M",
			MaxRate:      "100M",
			Reorder:      &reorderFalse,
			ReorderHold:  "30ms",
			ReorderDepth: 512,
			Hop:          "10m",
		}).relayConfig(psk)
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Inner) != 1 || cfg.Inner[0] != netip.MustParsePrefix("10.211.76.2/32") {
			t.Fatalf("unexpected Inner: %v", cfg.Inner)
		}
		if cfg.ConnWindow != 64<<20 {
			t.Fatalf("ConnWindow=%d, want %d", cfg.ConnWindow, uint64(64<<20))
		}
		if cfg.MaxRate != 100_000_000 {
			t.Fatalf("MaxRate=%d, want 100000000", cfg.MaxRate)
		}
		if cfg.Reorder {
			t.Fatal("expected Reorder=false")
		}
		if cfg.ReorderHold != 30*time.Millisecond {
			t.Fatalf("ReorderHold=%v, want 30ms", cfg.ReorderHold)
		}
		if cfg.ReorderDepth != 512 {
			t.Fatalf("ReorderDepth=%d, want 512", cfg.ReorderDepth)
		}
		if cfg.Hop != 10*time.Minute {
			t.Fatalf("Hop=%v, want 10m", cfg.Hop)
		}
	})

	t.Run("dual-stack tun-addr populates v4 and v6 Inner prefixes", func(t *testing.T) {
		cfg, err := (TsubasaOption{
			Password: "p",
			TunAddr:  "10.211.76.2/24,fd00::2/64",
		}).relayConfig(psk)
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Inner) != 2 ||
			cfg.Inner[0] != netip.MustParsePrefix("10.211.76.2/32") ||
			cfg.Inner[1] != netip.MustParsePrefix("fd00::2/128") {
			t.Fatalf("unexpected Inner: %v", cfg.Inner)
		}
	})
}

func TestTsubasaAppWakeRead(t *testing.T) {
	done := make(chan struct{})
	defer close(done)
	app := &tsubasaApp{
		q:    make(chan []byte),
		wake: make(chan struct{}, 1),
		done: done,
	}
	defer app.Close()

	errCh := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := app.ReadPacket()
		errCh <- err
	}()
	time.Sleep(30 * time.Millisecond)
	app.WakeRead()

	select {
	case err := <-errCh:
		if !errors.Is(err, relay.ErrNoPacket) {
			t.Fatalf("expected relay.ErrNoPacket, got %v", err)
		}
		if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
			t.Fatalf("WakeRead took too long: %v", elapsed)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("WakeRead did not wake blocked ReadPacket")
	}
}

func TestTsubasaConcurrentStartFailure(t *testing.T) {
	// Reserve and immediately close a local TCP port so connects fail fast.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	adapter, err := NewTsubasa(TsubasaOption{
		Name:      "race-test",
		Server:    "127.0.0.1",
		Port:      port,
		Password:  "test-password",
		Transport: "tcp",
		UDP:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()

	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, errs[idx] = adapter.DialContext(ctx, &C.Metadata{Host: "example.com", DstPort: 443})
		}(i)
	}
	wg.Wait()

	for i, e := range errs {
		if e == nil {
			t.Fatalf("goroutine %d: expected error from refused tcp port, got nil", i)
		}
	}
	adapter.mu.Lock()
	sess := adapter.session
	adapter.mu.Unlock()
	if sess != nil {
		t.Fatal("expected adapter.session to be cleared after failed start")
	}
}

func TestTsubasaResolveUDP(t *testing.T) {
	adapter, err := NewTsubasa(TsubasaOption{
		Name:     "resolve-test",
		Server:   "127.0.0.1",
		Port:     15300,
		Password: "p",
		UDP:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()

	meta := &C.Metadata{Host: "localhost", DstPort: 53}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := adapter.ResolveUDP(ctx, meta); err != nil {
		t.Fatalf("ResolveUDP failed: %v", err)
	}
	if !meta.DstIP.IsValid() {
		t.Fatalf("expected valid DstIP after ResolveUDP, got %v", meta.DstIP)
	}
}

func TestNewTsubasaFakeTCPConstraints(t *testing.T) {
	orig := fakeTCPSupported
	defer func() { fakeTCPSupported = orig }()

	base := func(transport string) TsubasaOption {
		return TsubasaOption{
			Name:      "ft",
			Server:    "127.0.0.1",
			Port:      15300,
			Password:  "p",
			Transport: transport,
			UDP:       true,
		}
	}

	fakeTCPSupported = func() bool { return false }
	for _, tr := range []string{"faketcp", "auto"} {
		if _, err := NewTsubasa(base(tr)); err == nil {
			t.Fatalf("expected unsupported platform error for transport %s", tr)
		}
	}

	fakeTCPSupported = func() bool { return true }
	for _, tr := range []string{"faketcp", "auto"} {
		a, err := NewTsubasa(base(tr))
		if err != nil {
			t.Fatalf("unexpected error for %s: %v", tr, err)
		}
		_ = a.Close()

		o1 := base(tr)
		o1.Interface = "en0"
		if _, err := NewTsubasa(o1); err == nil {
			t.Fatalf("expected interface-name rejection for %s", tr)
		}
		o2 := base(tr)
		o2.RoutingMark = 100
		if _, err := NewTsubasa(o2); err == nil {
			t.Fatalf("expected routing-mark rejection for %s", tr)
		}
	}
}

func TestTsubasaEnsurePSKCancel(t *testing.T) {
	adapter, err := NewTsubasa(TsubasaOption{
		Name:     "psk-cancel",
		Server:   "127.0.0.1",
		Port:     15300,
		Password: "p",
		UDP:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()

	// Saturate the global PSK derivation semaphore.
	for i := 0; i < cap(tsubasaPSKSem); i++ {
		tsubasaPSKSem <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(tsubasaPSKSem); i++ {
			<-tsubasaPSKSem
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := adapter.ensurePSK(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded when PSK sem is full, got %v", err)
	}
}

func TestTsubasaPacketConnParentCancelAndLifecycle(t *testing.T) {
	t.Run("parent cancel wakes ReadFrom and fails WriteTo", func(t *testing.T) {
		parentCtx, parentCancel := context.WithCancel(context.Background())
		pc := newTsubasaPacketConn(parentCtx, parentCancel, &tsubasaSession{})
		buf := make([]byte, 32)
		errCh := make(chan error, 1)
		go func() {
			_, _, err := pc.ReadFrom(buf)
			errCh <- err
		}()
		time.Sleep(30 * time.Millisecond)
		parentCancel()

		select {
		case err := <-errCh:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("expected net.ErrClosed on parent cancel, got %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("parent cancel did not wake ReadFrom")
		}
		addr := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
		if _, err := pc.WriteTo([]byte("x"), addr); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed on WriteTo after parent cancel, got %v", err)
		}
	})

	t.Run("pump closes flow on EOF", func(t *testing.T) {
		pcCtx, pcCancel := context.WithCancel(context.Background())
		pc := newTsubasaPacketConn(pcCtx, pcCancel, &tsubasaSession{})
		defer pc.Close()

		addr := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
		flow := newFakeFlow()
		entry := &tsubasaFlowEntry{key: addr.String(), flow: flow}
		entry.touch()
		pc.flows[entry.key] = entry
		done := make(chan struct{})
		go func() {
			defer close(done)
			pc.pump(entry, addr)
		}()
		flow.simulateEOF()

		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("pump did not exit after flow EOF")
		}
		pc.mu.Lock()
		_, exists := pc.flows[entry.key]
		pc.mu.Unlock()
		if exists {
			t.Fatal("expected flow removed from map on EOF")
		}
		if flow.closed.Load() != 1 {
			t.Fatalf("expected flow Close called once, got %d", flow.closed.Load())
		}
	})

	t.Run("packet mode flowIdle closes idle flow", func(t *testing.T) {
		pcCtx, pcCancel := context.WithCancel(context.Background())
		pc := newTsubasaPacketConn(pcCtx, pcCancel, &tsubasaSession{})
		pc.flowIdle = 40 * time.Millisecond
		defer pc.Close()

		addr := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
		flow := newFakeFlow()
		entry := &tsubasaFlowEntry{key: addr.String(), flow: flow, packetMode: true}
		entry.touch()
		pc.flows[entry.key] = entry
		done := make(chan struct{})
		go func() {
			defer close(done)
			pc.pump(entry, addr)
		}()

		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("idle packet-mode flow did not expire")
		}
		if flow.closed.Load() != 1 {
			t.Fatalf("expected idle flow closed once, got %d", flow.closed.Load())
		}
	})

	t.Run("maxFlows evicts oldest flow", func(t *testing.T) {
		origin, err := tsubasanetstack.NewOriginator(defaultTsubasaTunMTU, netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("1.1.1.1"), func([]byte) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		defer origin.Close()
		pcCtx, pcCancel := context.WithCancel(context.Background())
		pc := newTsubasaPacketConn(pcCtx, pcCancel, &tsubasaSession{origin: origin})
		pc.maxFlows = 2
		defer pc.Close()

		f1 := newFakeFlow()
		f2 := newFakeFlow()
		e1 := &tsubasaFlowEntry{key: "1.1.1.1:53", flow: f1}
		e1.lastActive.Store(time.Now().Add(-10 * time.Second).UnixNano())
		e2 := &tsubasaFlowEntry{key: "2.2.2.2:53", flow: f2}
		e2.lastActive.Store(time.Now().UnixNano())
		pc.flows[e1.key] = e1
		pc.flows[e2.key] = e2

		addr3 := &net.UDPAddr{IP: net.IPv4(3, 3, 3, 3), Port: 53}
		if _, err := pc.flowFor(pcCtx, addr3); err != nil {
			t.Fatalf("flowFor failed: %v", err)
		}
		if f1.closed.Load() != 1 || f2.closed.Load() != 0 {
			t.Fatalf("expected oldest flow f1 closed (got %d) and f2 kept (got %d)", f1.closed.Load(), f2.closed.Load())
		}
	})

	t.Run("SetWriteDeadline and SetDeadline enforced", func(t *testing.T) {
		pcCtx, pcCancel := context.WithCancel(context.Background())
		pc := newTsubasaPacketConn(pcCtx, pcCancel, &tsubasaSession{})
		defer pc.Close()

		addr := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
		flow := newFakeFlow()
		entry := &tsubasaFlowEntry{key: addr.String(), flow: flow}
		entry.touch()
		pc.flows[entry.key] = entry
		go pc.pump(entry, addr)

		past := time.Now().Add(-time.Second)
		if err := pc.SetWriteDeadline(past); err != nil {
			t.Fatal(err)
		}
		if flow.writeDeadline.Load() != past.UnixNano() {
			t.Fatal("expected SetWriteDeadline to propagate to existing flow")
		}
		if _, err := pc.WriteTo([]byte("late"), addr); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected os.ErrDeadlineExceeded from WriteTo, got %v", err)
		}

		if err := pc.SetDeadline(past); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 16)
		if _, _, err := pc.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected os.ErrDeadlineExceeded from ReadFrom, got %v", err)
		}
		if _, err := pc.WriteTo([]byte("late2"), addr); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected os.ErrDeadlineExceeded from WriteTo after SetDeadline, got %v", err)
		}
	})
}
