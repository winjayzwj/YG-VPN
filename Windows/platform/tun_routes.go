package platform

import "net/netip"

// A display name and an interface index can both be reused during teardown.
type tunLink struct {
	luid           uint64
	index4, index6 uint32
	up, require6   bool
}

func (r tunRequest) routeSamples() []netip.Addr {
	skip := make(map[netip.Addr]bool, len(r.Exclude))
	for _, s := range r.Exclude {
		if a, err := netip.ParseAddr(s); err == nil {
			skip[a.Unmap()] = true
		}
	}
	// Lookups only. Cover the synthetic pool and ordinary destinations in both
	// halves of IPv4, plus two independent IPv6 prefixes, with no packets.
	var targets []netip.Addr
	for _, raw := range []string{"198.18.10.1", "1.1.1.1", "208.67.222.222", "2001:4860:4860::8888", "2606:4700:4700::1111"} {
		addr := netip.MustParseAddr(raw)
		for skip[addr] {
			addr = addr.Next()
		}
		targets = append(targets, addr)
	}
	return targets
}

func (l tunLink) ready(owner uint64, targets []netip.Addr, best func(netip.Addr) (uint32, error)) bool {
	if owner == 0 || l.luid != owner || !l.up || l.index4 == 0 || (l.require6 && l.index6 == 0) {
		return false
	}
	for _, addr := range targets {
		want := l.index4
		if addr.Is6() {
			want = l.index6
			if want == 0 {
				continue
			}
		}
		selected, err := best(addr)
		if err != nil || selected != want {
			return false
		}
	}
	return true
}

// Ignore automatic local address entries (MIB_IPPROTO_LOCAL) and expired
// rows. Never remove routes by prefix, interface index or adapter name.
func tunnelRouteRemains(owner, luid uint64, protocol, lifetime uint32, loopback bool) bool {
	return owner != 0 && owner == luid && lifetime != 0 && protocol != 2 && !loopback
}

func (l tunLink) released(owner uint64, remaining bool) bool {
	return !remaining && (!l.up || l.luid != owner)
}

type tunnelFailures struct{ missed bool }

func (f *tunnelFailures) failed(ready bool) bool {
	stop := f.missed && !ready
	f.missed = !ready
	return stop
}
