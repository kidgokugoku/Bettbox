package outbound

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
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

func TestTsubasaPacketConnFlows(t *testing.T) {
	// openUDP on a session with no relay client falls back to the
	// originator; here we test the PacketConn multiplexing directly
	// with a session whose originator is replaced by flow injection
	// through a stubbed openUDP path: use a real session with a nil
	// originator would panic, so instead construct the PacketConn
	// and pre-seed flows via flowFor on a session with udp=nil is not
	// possible. Test the deadline/close behavior and flow reuse by
	// seeding the map.
	pc := newTsubasaPacketConn(context.Background(), &tsubasaSession{})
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
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pc.ReadFrom(buf); err == nil {
		t.Fatal("expected error after close")
	}
	var _ relay.DatagramFlow = flow
}

func TestNewTsubasaValidation(t *testing.T) {
	if _, err := NewTsubasa(TsubasaOption{Name: "x"}); err == nil {
		t.Fatal("expected error for missing server")
	}
	if _, err := NewTsubasa(TsubasaOption{Name: "x", Server: "127.0.0.1", Port: 1, Password: "p", Transport: "bogus"}); err == nil {
		t.Fatal("expected error for bad transport")
	}
	adapter, err := NewTsubasa(TsubasaOption{Name: "x", Server: "127.0.0.1", Port: 15300, Password: "p", UDP: true})
	if err != nil {
		t.Fatal(err)
	}
	if adapter.Type().String() != "Tsubasa" || !adapter.SupportUDP() {
		t.Fatalf("type=%v udp=%v", adapter.Type(), adapter.SupportUDP())
	}
	adapter.Close()
}
