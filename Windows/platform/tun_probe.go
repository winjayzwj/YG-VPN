package platform

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

const (
	tunTestName = "yg-tun-health.invalid"
	tunAnswer4  = "192.0.2.117"
	tunAnswer6  = "2001:db8::117"
)

// Query only the service core's synthetic hosts entry, from the TUN address
// to its own gateway. Do not follow a competing VPN's route to the gateway.
func (l tunLink) probe(parent context.Context, best func(netip.Addr) (uint32, error), exchange func(context.Context, netip.Addr, netip.Addr, string) bool) bool {
	ctx, cancel := context.WithTimeout(parent, 900*time.Millisecond)
	defer cancel()
	check := func(index uint32, src, answer string) bool {
		local := netip.MustParseAddr(src)
		peer := local.Next()
		selected, err := best(peer)
		return index != 0 && err == nil && selected == index && exchange(ctx, local, peer, answer)
	}
	return check(l.index4, tunIPv4, tunAnswer4) && (l.index6 == 0 || check(l.index6, tunIPv6, tunAnswer6))
}

func probeGateway(ctx context.Context, src, peer netip.Addr, answer string) bool {
	return probeResolver(ctx, src, netip.AddrPortFrom(peer, 53), answer)
}

func probeResolver(ctx context.Context, src netip.Addr, peer netip.AddrPort, answer string) bool {
	return queryTunnel(ctx, src, peer, answer, "udp") && queryTunnel(ctx, src, peer, answer, "tcp")
}

func queryTunnel(ctx context.Context, src netip.Addr, peer netip.AddrPort, answer, transport string) bool {
	family := "4"
	if src.Is6() {
		family = "6"
	}
	var dialed atomic.Bool
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if network != "udp" && network != transport {
			return nil, net.ErrClosed
		}
		// net.Resolver uses DNS stream framing for a TCP connection.
		var local net.Addr = &net.UDPAddr{IP: src.AsSlice()}
		if transport == "tcp" {
			local = &net.TCPAddr{IP: src.AsSlice()}
		}
		d := net.Dialer{LocalAddr: local}
		c, err := d.DialContext(ctx, transport+family, peer.String())
		if err == nil {
			dialed.Store(true)
		}
		return c, err
	}}
	ips, err := resolver.LookupNetIP(ctx, "ip"+family, tunTestName+".")
	return err == nil && dialed.Load() && len(ips) == 1 && ips[0].Unmap() == netip.MustParseAddr(answer)
}
