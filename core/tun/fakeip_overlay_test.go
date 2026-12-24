//go:build with_gvisor && !no_tailscale

package tun

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/constant"
	singtun "github.com/metacubex/sing-tun"
)

func parseOverlayTestConfig(t *testing.T, yamlCfg string) (*config.Config, BaseRoutes) {
	t.Helper()
	rawCfg := parseRawProfile(t, yamlCfg)
	cfg, err := config.ParseRawConfig(rawCfg)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, SnapshotRoutes(cfg)
}

func TestOverlayRoutesSkipLocalAndSync(t *testing.T) {
	prevHome := constant.Path.HomeDir()
	constant.SetHomeDir(t.TempDir())
	defer constant.SetHomeDir(prevHome)

	prevAndroid, prevLocal := isAndroid, localConnectedPrefixes
	defer func() {
		isAndroid = prevAndroid
		localConnectedPrefixes = prevLocal
	}()
	isAndroid = false

	const baseYAML = `
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
proxies:
  - name: Tailscale
    type: tailscale
    hostname: bettbox-test
    udp: true
rules:
  - IP-CIDR,100.64.0.0/10,Tailscale,no-resolve
  - IP-CIDR,192.168.1.0/24,Tailscale,no-resolve
  - MATCH,DIRECT
tun:
  enable: true
  auto-route: true
  route-exclude-address:
    - 10.0.0.0/8
    - 172.16.0.0/12
    - 192.168.0.0/16
`

	t.Run("exact overlap keeps local subnet excluded and syncs across networks", func(t *testing.T) {
		local := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
		localConnectedPrefixes = func(*config.Config) []netip.Prefix { return local }

		cfg, base := parseOverlayTestConfig(t, baseYAML)
		ApplyRoutes(cfg, base)

		// 192.168.0.0/16 must remain intact in RouteExcludeAddress.
		if !slices.Equal(CloneSortedPrefixes(cfg.General.Tun.RouteExcludeAddress), CloneSortedPrefixes(base.RouteExcludeAddress)) {
			t.Fatalf("expected RouteExcludeAddress %v unchanged, got %v", base.RouteExcludeAddress, cfg.General.Tun.RouteExcludeAddress)
		}
		// sing-tun BuildAutoRouteRanges must not include 192.168.1.0/24, and must include 100.64.0.0/10.
		opts := singtun.Options{
			AutoRoute:                true,
			Inet4Address:             []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
			Inet4RouteExcludeAddress: cfg.General.Tun.RouteExcludeAddress,
		}
		ranges, err := opts.BuildAutoRouteRanges(false)
		if err != nil {
			t.Fatal(err)
		}
		if prefixSetContains(t, ranges, "192.168.1.1") {
			t.Fatalf("expected 192.168.1.1 excluded from auto routes, got %v", ranges)
		}
		if !prefixSetContains(t, ranges, "100.64.0.1") {
			t.Fatalf("expected 100.64.0.1 included in auto routes, got %v", ranges)
		}

		// Second sync at home is a no-op.
		if changed := SyncRoutes(cfg, base); changed {
			t.Fatal("expected second SyncRoutes at home to be a no-op")
		}

		// Moving away to another subnet punches 192.168.1.0/24 out so Tailscale gets it.
		local = []netip.Prefix{netip.MustParsePrefix("10.0.5.0/24")}
		if changed := SyncRoutes(cfg, base); !changed {
			t.Fatal("expected SyncRoutes to report change when leaving home subnet")
		}
		if prefixSetContains(t, cfg.General.Tun.RouteExcludeAddress, "192.168.1.1") {
			t.Fatalf("expected 192.168.1.0/24 punched out when away, got %v", cfg.General.Tun.RouteExcludeAddress)
		}
		if !prefixSetContains(t, cfg.General.Tun.RouteExcludeAddress, "192.168.2.1") {
			t.Fatalf("expected 192.168.2.0/24 still excluded when away, got %v", cfg.General.Tun.RouteExcludeAddress)
		}

		// Returning home restores 192.168.0.0/16 intact.
		local = []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
		if changed := SyncRoutes(cfg, base); !changed {
			t.Fatal("expected SyncRoutes to report change when returning home")
		}
		if !slices.Equal(CloneSortedPrefixes(cfg.General.Tun.RouteExcludeAddress), CloneSortedPrefixes(base.RouteExcludeAddress)) {
			t.Fatalf("expected RouteExcludeAddress restored to %v, got %v", base.RouteExcludeAddress, cfg.General.Tun.RouteExcludeAddress)
		}
	})

	t.Run("supernet overlap punches only non-local half", func(t *testing.T) {
		localConnectedPrefixes = func(*config.Config) []netip.Prefix {
			return []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
		}
		cfg, base := parseOverlayTestConfig(t, `
proxies:
  - name: Tailscale
    type: tailscale
    hostname: bettbox-test
    udp: true
rules:
  - IP-CIDR,192.168.0.0/23,Tailscale,no-resolve
  - MATCH,DIRECT
tun:
  enable: true
  auto-route: true
  route-exclude-address:
    - 192.168.0.0/16
`)
		ApplyRoutes(cfg, base)
		if prefixSetContains(t, cfg.General.Tun.RouteExcludeAddress, "192.168.0.10") {
			t.Fatalf("expected 192.168.0.0/24 punched out, got %v", cfg.General.Tun.RouteExcludeAddress)
		}
		if !prefixSetContains(t, cfg.General.Tun.RouteExcludeAddress, "192.168.1.10") {
			t.Fatalf("expected local 192.168.1.0/24 kept excluded, got %v", cfg.General.Tun.RouteExcludeAddress)
		}
	})

	t.Run("explicit RouteAddress skips local subnet but appends remote overlay", func(t *testing.T) {
		localConnectedPrefixes = func(*config.Config) []netip.Prefix {
			return []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
		}
		cfg, base := parseOverlayTestConfig(t, `
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
proxies:
  - name: Tailscale
    type: tailscale
    hostname: bettbox-test
    udp: true
rules:
  - IP-CIDR,100.64.0.0/10,Tailscale,no-resolve
  - IP-CIDR,192.168.1.0/24,Tailscale,no-resolve
  - MATCH,DIRECT
tun:
  enable: true
  auto-route: true
  route-address:
    - 1.0.0.0/8
`)
		ApplyRoutes(cfg, base)
		if prefixSetContains(t, cfg.General.Tun.RouteAddress, "192.168.1.1") {
			t.Fatalf("expected local 192.168.1.0/24 not appended to RouteAddress, got %v", cfg.General.Tun.RouteAddress)
		}
		if !prefixSetContains(t, cfg.General.Tun.RouteAddress, "100.64.0.1") {
			t.Fatalf("expected remote 100.64.0.0/10 appended to RouteAddress, got %v", cfg.General.Tun.RouteAddress)
		}
		if !prefixSetContains(t, cfg.General.Tun.RouteAddress, "198.18.0.1") {
			t.Fatalf("expected fake-ip 198.18.0.0/16 appended to RouteAddress, got %v", cfg.General.Tun.RouteAddress)
		}
	})
}
