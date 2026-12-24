package tun

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/constant"
	"go4.org/netipx"
)

func prefixSetContains(t *testing.T, prefixes []netip.Prefix, addr string) bool {
	t.Helper()
	var builder netipx.IPSetBuilder
	for _, p := range prefixes {
		builder.AddPrefix(p)
	}
	set, err := builder.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	return set.Contains(netip.MustParseAddr(addr))
}

func TestSubtractPrefixes(t *testing.T) {
	p192 := netip.MustParsePrefix("192.168.0.0/16")
	p192_0 := netip.MustParsePrefix("192.168.0.0/24")
	p192_1 := netip.MustParsePrefix("192.168.1.0/24")
	p192_0_23 := netip.MustParsePrefix("192.168.0.0/23")

	t.Run("exact removal empties slice", func(t *testing.T) {
		got := subtractPrefixes([]netip.Prefix{p192_1}, []netip.Prefix{p192_1})
		if len(got) != 0 {
			t.Fatalf("expected empty result, got %v", got)
		}
	})

	t.Run("supernet overlap leaves local subnet", func(t *testing.T) {
		rem := subtractPrefixes([]netip.Prefix{p192_0_23}, []netip.Prefix{p192_1})
		got := subtractPrefixes([]netip.Prefix{p192}, rem)
		if prefixSetContains(t, got, "192.168.0.10") {
			t.Fatalf("expected 192.168.0.0/24 punched out, got %v", got)
		}
		if !prefixSetContains(t, got, "192.168.1.10") {
			t.Fatalf("expected 192.168.1.0/24 retained, got %v", got)
		}
		if !prefixSetContains(t, []netip.Prefix{p192_0}, "192.168.0.1") {
			t.Fatal("sanity check failed")
		}
	})
}

func TestFakeIPNotMaskedByLocalConnectedPrefixes(t *testing.T) {
	prevHome := constant.Path.HomeDir()
	constant.SetHomeDir(t.TempDir())
	defer constant.SetHomeDir(prevHome)

	prevAndroid, prevLocal := isAndroid, localConnectedPrefixes
	defer func() {
		isAndroid = prevAndroid
		localConnectedPrefixes = prevLocal
	}()
	isAndroid = false
	localConnectedPrefixes = func(*config.Config) []netip.Prefix {
		return []netip.Prefix{
			netip.MustParsePrefix("192.168.1.0/24"),
			netip.MustParsePrefix("198.18.0.0/16"),
		}
	}

	rawCfg := parseRawProfile(t, `
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
tun:
  enable: true
  auto-route: true
  route-exclude-address:
    - 192.168.0.0/16
    - 198.18.0.0/16
`)
	cfg, err := config.ParseRawConfig(rawCfg)
	if err != nil {
		t.Fatal(err)
	}
	base := SnapshotRoutes(cfg)
	ApplyRoutes(cfg, base)

	if prefixSetContains(t, cfg.General.Tun.RouteExcludeAddress, "198.18.0.42") {
		t.Fatalf("expected fake-ip range punched out even when present in local list, got %v", cfg.General.Tun.RouteExcludeAddress)
	}
	if !prefixSetContains(t, cfg.General.Tun.RouteExcludeAddress, "192.168.1.72") {
		t.Fatalf("expected LAN range excluded, got %v", cfg.General.Tun.RouteExcludeAddress)
	}
	if !slices.Equal(base.RouteExcludeAddress, []netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/16"),
	}) {
		t.Fatalf("SnapshotRoutes base was mutated: %v", base.RouteExcludeAddress)
	}
}
