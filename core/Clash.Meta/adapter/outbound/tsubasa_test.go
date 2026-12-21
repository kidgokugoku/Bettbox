//go:build !no_tsubasa

package outbound

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	C "github.com/metacubex/mihomo/constant"
)

type fakeFlow struct {
	recv chan []byte
	sent [][]byte
}

func (f *fakeFlow) SendDatagram(p []byte) error {
	f.sent = append(f.sent, append([]byte(nil), p...))
	f.recv <- append([]byte("echo:"), p...)
	return nil
}
func (f *fakeFlow) ReadDatagram() ([]byte, error) {
	p, ok := <-f.recv
	if !ok {
		return nil, errors.New("closed")
	}
	return p, nil
}
func (f *fakeFlow) SetReadDeadline(time.Time) error { return nil }
func (f *fakeFlow) Close() error                    { close(f.recv); return nil }

func TestTsubasaPacketConnFlowsAndDeadlineWake(t *testing.T) {
	callerCtx, callerCancel := context.WithCancel(context.Background())
	pcCtx, pcCancel := context.WithCancel(context.Background())
	callerCancel()

	pc := newTsubasaPacketConn(pcCtx, pcCancel, &tsubasaSession{})
	if callerCtx.Err() == nil || pc.ctx.Err() != nil {
		t.Fatal("packetConn ctx should not be tied to caller dial ctx")
	}

	addr := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
	flow := &fakeFlow{recv: make(chan []byte, 4)}
	pc.flows[addr.String()] = flow
	go pc.pump(addr.String(), flow, addr)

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
		{"paths on tcp", base(func(o *TsubasaOption) { o.Transport = "tcp"; o.Paths = 2 })},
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
