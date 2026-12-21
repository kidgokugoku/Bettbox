//go:build no_tsubasa

package outbound

import "testing"

func TestNewTsubasaDisabled(t *testing.T) {
	if _, err := NewTsubasa(TsubasaOption{
		Name:     "x",
		Server:   "127.0.0.1",
		Port:     15300,
		Password: "p",
	}); err == nil {
		t.Fatal("expected error when built with no_tsubasa")
	}
}
