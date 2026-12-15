package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestTunnelRouteReady(t *testing.T) {
	req := tunRequest{Exclude: []string{"198.18.10.1", "::ffff:1.1.1.1", "2606:4700:4700::1111"}}
	samples := req.routeSamples()
	var v4, v6 int
	for _, a := range samples {
		if a.String() == "198.18.10.1" || a.String() == "1.1.1.1" || a.String() == "2606:4700:4700::1111" {
			t.Fatal("exclusion used as proof")
		}
		if a.Is4() {
			v4++
		} else {
			v6++
		}
	}
	if v4 < 3 || v6 < 2 {
		t.Fatal(v4, v6)
	}
	ok := tunLink{luid: 123, up: true, index4: 12, index6: 14, require6: true}
	for _, name := range []string{"dual", "v4-only", "missing-v6", "foreign-v4", "foreign-v6", "index-reuse", "query-error", "missing-v4"} {
		link := ok
		switch name {
		case "v4-only":
			link.require6 = false
			link.index6 = 0
		case "missing-v6":
			link.index6 = 0
		case "index-reuse":
			link.luid++
		case "missing-v4":
			link.index4 = 0
		}
		check := func(addr netip.Addr) (uint32, error) {
			if name == "query-error" {
				return 0, errors.New("query")
			}
			if addr.Is6() {
				if name == "foreign-v6" {
					return 25, nil
				}
				return 14, nil
			}
			if name == "foreign-v4" && addr.As4()[0] < 128 {
				return 2, nil
			}
			return 12, nil
		}
		if link.ready(ok.luid, samples, check) != (name == "dual" || name == "v4-only") {
			t.Errorf("wrong result for %s", name)
		}
	}
}
func TestTunnelResidueBoundToLUID(t *testing.T) {
	for _, tc := range []struct {
		name          string
		owner         uint64
		proto, life   uint32
		loop, blocked bool
	}{
		{"our default", 123, 3, 1, false, true}, {"our IPv6 split", 123, 3, ^uint32(0), false, true},
		{"foreign same index", 124, 3, 1, false, false}, {"on-link local", 123, 2, 1, false, false},
		{"loopback", 123, 3, 1, true, false}, {"expired", 123, 3, 0, false, false},
	} {
		if tunnelRouteRemains(123, tc.owner, tc.proto, tc.life, tc.loop) != tc.blocked {
			t.Error(tc.name)
		}
	}
	if !(tunLink{luid: 124, up: true}).released(123, false) || (tunLink{luid: 123, up: true}).released(123, false) || (tunLink{}).released(123, true) {
		t.Fatal("adapter down is not route cleanup")
	}
}
func TestTunnelMissedChecks(t *testing.T) {
	var f tunnelFailures
	for i, ready := range []bool{false, true, false, false} {
		if f.failed(ready) != (i == 3) {
			t.Fatal(i)
		}
	}
}

func TestControlledTunnelProbe(t *testing.T) {
	data, err := (tunRequest{Port: 1141, DNSPort: 1142}).config()
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct{ Hosts map[string][]string }
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Hosts[tunTestName], []string{tunAnswer4, tunAnswer6}) {
		t.Fatal("missing local answers")
	}
	link := tunLink{luid: 7, up: true, index4: 4, index6: 6, require6: true}
	for _, fault := range []string{"none", "foreign-route", "v4-hang", "v6-hang"} {
		calls := 0
		best := func(ip netip.Addr) (uint32, error) {
			if fault == "foreign-route" {
				return 2, nil
			}
			if ip.Is4() {
				return 4, nil
			}
			return 6, nil
		}
		probe := func(_ context.Context, src, dst netip.Addr, want string) bool {
			calls++
			if dst != src.Next() {
				t.Fatal("not the tunnel gateway")
			}
			if src.Is4() {
				return fault != "v4-hang" && want == tunAnswer4
			}
			return fault != "v6-hang" && want == tunAnswer6
		}
		ok := link.probe(t.Context(), best, probe)
		if ok != (fault == "none") || fault == "foreign-route" && calls != 0 {
			t.Errorf("invalid probe for %s", fault)
		}
	}
}

func TestTunnelProbeRejectsSilentTCP(t *testing.T) {
	// A UDP DNS responder can stay up after the mixed stack loses its TCP loop.
	addr := netip.MustParseAddr("127.0.0.1")
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: addr.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	peer := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	tcp, err := net.Listen("tcp4", peer.String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	served := make(chan bool, 1)
	go func() {
		p := make([]byte, 512)
		n, a, e := udp.ReadFromUDP(p)
		if e != nil || n < 17 {
			served <- false
			return
		}
		end := bytes.IndexByte(p[12:n], 0)
		if end < 0 || end+17 > n {
			served <- false
			return
		}
		p = p[:end+17]
		copy(p[2:12], []byte{0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0})
		p = append(p, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 192, 0, 2, 117)
		_, e = udp.WriteToUDP(p, a)
		served <- e == nil
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
	defer cancel()
	ok := probeResolver(ctx, addr, peer, tunAnswer4)
	select {
	case good := <-served:
		if !good {
			t.Fatal("no UDP response")
		}
	case <-time.After(time.Second):
		t.Fatal("UDP missing")
	}
	if ok {
		t.Fatal("UDP alone certified a dead TCP path")
	}
}

func TestPropertyTunnelReadiness(t *testing.T) {
	for mask := 0; mask < 256; mask++ {
		l := tunLink{luid: 70, index4: 13, index6: 14, up: mask&1 != 0, require6: mask&2 != 0}
		if mask&4 != 0 {
			l.index6 = 0
		}
		if mask&8 != 0 {
			l.luid++
		}
		best := func(ip netip.Addr) (uint32, error) {
			if ip.Is4() {
				return 13 + uint32(mask&16), nil
			}
			return 14 + uint32(mask&32), nil
		}
		route := l.ready(70, (tunRequest{}).routeSamples(), best)
		probe := l.probe(t.Context(), best, func(_ context.Context, src, peer netip.Addr, _ string) bool {
			if src.Is4() {
				return mask&64 == 0
			}
			return mask&128 == 0
		})
		want := l.up && l.luid == 70 && mask&16 == 0 && (!l.require6 || l.index6 != 0) && (l.index6 == 0 || mask&32 == 0)
		if route != want || route && probe != (mask&64 == 0 && (l.index6 == 0 || mask&128 == 0)) {
			t.Fatal("partial tunnel readiness", mask)
		}
	}
}
