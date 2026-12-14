package platform

import (
	"maps"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type networkPath struct {
	luid        uint64
	source      netip.Prefix
	gateway     netip.Addr
	metric      uint64
	dns         [32]byte
	destination netip.Prefix
}

// Comparing a set ignores enumeration order, route age and lease renewals.
type networkPaths map[networkPath]struct{}

func (p networkPaths) add(name string, path networkPath) {
	ip := path.source.Addr()
	if !path.source.IsValid() || !ip.IsGlobalUnicast() || ip.BitLen() != path.gateway.BitLen() || strings.EqualFold(name, tunDevice) {
		return
	}
	p[path] = struct{}{}
}

func watchPaths(subscribe func(string, func(uintptr)) (func(), error), read func() (networkPaths, error), changed func(), interval time.Duration) (func(), error) {
	pending := make(chan struct{}, 1)
	notify := func(kind uintptr) {
		if kind > 2 {
			return
		} // parameter, add, delete
		select {
		case pending <- struct{}{}:
		default:
		}
	}
	addresses, err := subscribe("NotifyUnicastIpAddressChange", notify)
	if err != nil {
		return nil, err
	}
	routes, err := subscribe("NotifyRouteChange2", notify)
	if err != nil {
		addresses()
		return nil, err
	}
	last, initialErr := read()
	stop := make(chan struct{})
	go func() {
		var tick <-chan time.Time
		for {
			select {
			case <-stop:
				return
			case <-pending:
				// Bound work during a route storm without postponing it indefinitely.
				if tick == nil {
					tick = time.After(interval)
				}
			case <-tick:
				tick = nil
				next, err := read()
				if err != nil || (initialErr == nil && maps.Equal(last, next)) {
					continue
				}
				last, initialErr = next, nil
				select {
				case <-stop:
					return
				default:
					changed()
				}
			}
		}
	}()
	return sync.OnceFunc(func() { close(stop); routes(); addresses() }), nil
}

// NetworkSnapshot belongs to the desktop monitor. Its periodic read also
// catches online-to-online changes when an IP Helper notification was lost.
type NetworkSnapshot struct {
	seen  bool
	paths networkPaths
}

func (n *NetworkSnapshot) observe(p networkPaths) (up, changed bool) {
	changed = n.seen && !maps.Equal(n.paths, p)
	n.seen, n.paths = true, p
	return len(p) > 0, changed
}

func (n *NetworkSnapshot) Read() (up, changed bool, err error) {
	paths, err := readPaths()
	if err != nil {
		return false, false, err
	}
	up, changed = n.observe(paths)
	return up, changed, nil
}

// A TUN user core is pinned to the adapter selected before the TUN came
// up. Only trigger migration when another usable IPv4 default exists.
func (n NetworkSnapshot) NeedsRebind(luid uint64) bool {
	if luid == 0 {
		return false
	}
	alternative := false
	for path := range n.paths {
		if !path.source.Addr().Is4() {
			continue
		}
		if path.luid == luid {
			return false
		}
		alternative = true
	}
	return alternative
}

// OpenVPN def1 leaves the physical default route in place. Two /1 routes
// cover the same family only if both belong to the same interface.
type splitFamily struct {
	luid uint64
	bits int
}
type splitDefaults map[splitFamily]uint8

func (m splitDefaults) add(luid uint64, p netip.Prefix) {
	if p.Bits() != 1 {
		return
	}
	addr := p.Masked().Addr()
	first := addr.As16()[0]
	if addr.Is4() {
		first = addr.As4()[0]
	}
	m[splitFamily{luid, addr.BitLen()}] |= 1 << (first >> 7)
}
func (m splitDefaults) covers(luid uint64, bits int) bool { return m[splitFamily{luid, bits}] == 3 }
