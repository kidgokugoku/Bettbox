package tun

import (
	"net"
	"net/netip"
	"slices"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	rulesCommon "github.com/metacubex/mihomo/rules/common"
	"go4.org/netipx"
)

type BaseRoutes struct {
	RouteAddress             []netip.Prefix
	RouteExcludeAddress      []netip.Prefix
	Inet4RouteAddress        []netip.Prefix
	Inet6RouteAddress        []netip.Prefix
	Inet4RouteExcludeAddress []netip.Prefix
	Inet6RouteExcludeAddress []netip.Prefix
}

func SnapshotRoutes(cfg *config.Config) BaseRoutes {
	if cfg == nil || cfg.General == nil {
		return BaseRoutes{}
	}
	tun := &cfg.General.Tun
	return BaseRoutes{
		RouteAddress:             slices.Clone(tun.RouteAddress),
		RouteExcludeAddress:      slices.Clone(tun.RouteExcludeAddress),
		Inet4RouteAddress:        slices.Clone(tun.Inet4RouteAddress),
		Inet6RouteAddress:        slices.Clone(tun.Inet6RouteAddress),
		Inet4RouteExcludeAddress: slices.Clone(tun.Inet4RouteExcludeAddress),
		Inet6RouteExcludeAddress: slices.Clone(tun.Inet6RouteExcludeAddress),
	}
}

func fakeIPPrefixes(cfg *config.Config) []netip.Prefix {
	dns := cfg.DNS
	if dns == nil || !dns.Enable || dns.EnhancedMode != C.DNSFakeIP {
		return nil
	}
	var prefixes []netip.Prefix
	if dns.FakeIPPool != nil && dns.FakeIPRange.IsValid() {
		prefixes = append(prefixes, dns.FakeIPRange.Masked())
	}
	if cfg.General.IPv6 && dns.FakeIPPool6 != nil && dns.FakeIPRange6.IsValid() {
		prefixes = append(prefixes, dns.FakeIPRange6.Masked())
	}
	return prefixes
}

func familyRouteSet(is4 bool, lists ...[]netip.Prefix) *netipx.IPSet {
	var builder netipx.IPSetBuilder
	found := false
	for _, list := range lists {
		for _, prefix := range list {
			if prefix.IsValid() && prefix.Addr().Is4() == is4 {
				builder.AddPrefix(prefix.Masked())
				found = true
			}
		}
	}
	if !found {
		return nil
	}
	set, err := builder.IPSet()
	if err != nil {
		return nil
	}
	return set
}

func subtractPrefixes(prefixes []netip.Prefix, remove []netip.Prefix) []netip.Prefix {
	if len(prefixes) == 0 || len(remove) == 0 {
		return prefixes
	}
	overlap := false
	for _, prefix := range prefixes {
		for _, rem := range remove {
			if prefix.IsValid() && rem.IsValid() && prefix.Overlaps(rem) {
				overlap = true
				break
			}
		}
		if overlap {
			break
		}
	}
	if !overlap {
		return prefixes
	}
	var builder netipx.IPSetBuilder
	for _, prefix := range prefixes {
		if prefix.IsValid() {
			builder.AddPrefix(prefix.Masked())
		}
	}
	for _, rem := range remove {
		if rem.IsValid() {
			builder.RemovePrefix(rem.Masked())
		}
	}
	set, err := builder.IPSet()
	if err != nil {
		return prefixes
	}
	return set.Prefixes()
}

var localConnectedPrefixes = defaultLocalConnectedPrefixes

func defaultLocalConnectedPrefixes(cfg *config.Config) []netip.Prefix {
	if isAndroid {
		return nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var tunDevice string
	var tunAddrs []netip.Prefix
	if cfg != nil && cfg.General != nil {
		tunDevice = cfg.General.Tun.Device
		for _, p := range cfg.General.Tun.Inet4Address {
			if p.IsValid() {
				tunAddrs = append(tunAddrs, p.Masked())
			}
		}
		for _, p := range cfg.General.Tun.Inet6Address {
			if p.IsValid() {
				tunAddrs = append(tunAddrs, p.Masked())
			}
		}
	}
	var result []netip.Prefix
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		if tunDevice != "" && iface.Name == tunDevice {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var ifacePrefixes []netip.Prefix
		isTunIface := false
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if !ip.IsValid() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if ip.Is4() && bits == 128 && ones >= 96 {
				ones -= 96
				bits = 32
			}
			if ones <= 0 || bits != ip.BitLen() {
				continue
			}
			prefix := netip.PrefixFrom(ip, ones).Masked()
			for _, tunAddr := range tunAddrs {
				if prefix.Overlaps(tunAddr) {
					isTunIface = true
					break
				}
			}
			if isTunIface {
				break
			}
			ifacePrefixes = append(ifacePrefixes, prefix)
		}
		if isTunIface {
			continue
		}
		result = append(result, ifacePrefixes...)
	}
	return result
}

func overlayRulePrefixes(cfg *config.Config) []netip.Prefix {
	if len(cfg.Rules) == 0 || len(cfg.Proxies) == 0 {
		return nil
	}
	var prefixes []netip.Prefix
	for _, rule := range cfg.Rules {
		if wrapper, ok := rule.(C.RuleWrapper); ok {
			if wrapper.IsDisabled() {
				continue
			}
			rule = wrapper.Unwrap()
		}
		ipcidr, ok := rule.(*rulesCommon.IPCIDR)
		if !ok {
			continue
		}
		prefix, isSourceIP, _ := ipcidr.Options()
		if isSourceIP {
			continue
		}
		proxy := cfg.Proxies[rule.Adapter()]
		if proxy == nil || outbound.OverlayStateDir(proxy.Adapter()) == "" {
			continue
		}
		if prefix.Addr().Is4In6() {
			bits := prefix.Bits() - 96
			if bits < 0 {
				continue
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), bits)
		}
		prefix = prefix.Masked()
		if !prefix.IsValid() || prefix.Bits() == 0 {
			continue
		}
		if prefix.Addr().Is6() && !cfg.General.IPv6 {
			continue
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes
}

func computeTunRoutes(cfg *config.Config, base BaseRoutes) (routeAddress, routeExclude, inet4Exclude, inet6Exclude []netip.Prefix) {
	fakes := fakeIPPrefixes(cfg)
	overlays := overlayRulePrefixes(cfg)
	if len(overlays) > 0 {
		if local := localConnectedPrefixes(cfg); len(local) > 0 {
			overlays = subtractPrefixes(overlays, local)
		}
	}
	prefixes := append(fakes, overlays...)

	routeAddress = slices.Clone(base.RouteAddress)
	routeExclude = slices.Clone(base.RouteExcludeAddress)
	inet4Exclude = slices.Clone(base.Inet4RouteExcludeAddress)
	inet6Exclude = slices.Clone(base.Inet6RouteExcludeAddress)

	if len(prefixes) == 0 {
		return routeAddress, routeExclude, inet4Exclude, inet6Exclude
	}
	routeLists := [][]netip.Prefix{routeAddress}
	if !isAndroid {
		routeLists = append(routeLists, base.Inet4RouteAddress, base.Inet6RouteAddress)
	}
	for _, prefix := range prefixes {
		set := familyRouteSet(prefix.Addr().Is4(), routeLists...)
		if set == nil || set.ContainsPrefix(prefix) {
			continue
		}
		routeAddress = append(routeAddress, prefix)
		routeLists[0] = routeAddress
	}
	routeExclude = subtractPrefixes(routeExclude, prefixes)
	if !isAndroid {
		inet4Exclude = subtractPrefixes(inet4Exclude, prefixes)
		inet6Exclude = subtractPrefixes(inet6Exclude, prefixes)
	}
	return routeAddress, routeExclude, inet4Exclude, inet6Exclude
}

func ApplyRoutes(cfg *config.Config, base BaseRoutes) {
	if cfg == nil || cfg.General == nil {
		return
	}
	routeAddress, routeExclude, inet4Exclude, inet6Exclude := computeTunRoutes(cfg, base)
	tun := &cfg.General.Tun
	tun.RouteAddress = routeAddress
	tun.RouteExcludeAddress = routeExclude
	if !isAndroid {
		tun.Inet4RouteExcludeAddress = inet4Exclude
		tun.Inet6RouteExcludeAddress = inet6Exclude
	}
}

func SyncRoutes(cfg *config.Config, base BaseRoutes) bool {
	if isAndroid || cfg == nil || cfg.General == nil {
		return false
	}
	routeAddress, routeExclude, inet4Exclude, inet6Exclude := computeTunRoutes(cfg, base)
	tun := &cfg.General.Tun
	changed := !slices.Equal(CloneSortedPrefixes(tun.RouteAddress), CloneSortedPrefixes(routeAddress)) ||
		!slices.Equal(CloneSortedPrefixes(tun.RouteExcludeAddress), CloneSortedPrefixes(routeExclude)) ||
		!slices.Equal(CloneSortedPrefixes(tun.Inet4RouteExcludeAddress), CloneSortedPrefixes(inet4Exclude)) ||
		!slices.Equal(CloneSortedPrefixes(tun.Inet6RouteExcludeAddress), CloneSortedPrefixes(inet6Exclude))
	if !changed {
		return false
	}
	tun.RouteAddress = routeAddress
	tun.RouteExcludeAddress = routeExclude
	tun.Inet4RouteExcludeAddress = inet4Exclude
	tun.Inet6RouteExcludeAddress = inet6Exclude
	return true
}

func RouteFakeIP(cfg *config.Config) {
	ApplyRoutes(cfg, SnapshotRoutes(cfg))
}
