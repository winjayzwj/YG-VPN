package platform

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestPathSnapshot(t *testing.T) {
	base := networkPath{1, netip.MustParsePrefix("192.0.2.2/24"), netip.MustParseAddr("192.0.2.1"), 10, [32]byte{}, netip.Prefix{}}
	p := networkPaths{}
	for _, tc := range []struct{ name, ip, gw string }{
		{tunDevice, "198.19.0.1/16", "198.19.0.2"},
		{"yg vpn tun", "2001:db8::42/64", "fe80::1"},
		{"wifi", "169.254.0.2/16", "169.254.0.1"},
		{"wifi", "fe80::1/64", "fe80::2"},
		{"wifi", "192.0.2.1/24", "fe80::1"},
		{"wifi", "127.0.0.1/8", "127.0.0.2"},
	} {
		p.add(tc.name, networkPath{2, netip.MustParsePrefix(tc.ip), netip.MustParseAddr(tc.gw), 5, [32]byte{}, netip.Prefix{}})
	}
	if len(p) != 0 {
		t.Fatal("non-routable or self paths counted", p)
	}
	p.add("wifi", base)
	p.add("wifi", base)
	p.add("wwan", networkPath{3, netip.MustParsePrefix("2001:db8::1/64"), netip.MustParseAddr("fe80::1"), 3, [32]byte{}, netip.Prefix{}})
	if len(p) != 2 {
		t.Fatal(p)
	}
}

func TestPathNotifications(t *testing.T) {
	var reads atomic.Int32
	var cancels atomic.Int32
	callbacks := map[string]func(uintptr){}
	subscribe := func(name string, fn func(uintptr)) (func(), error) {
		callbacks[name] = fn
		return func() { cancels.Add(1) }, nil
	}
	path := networkPath{1, netip.MustParsePrefix("192.0.2.2/24"), netip.MustParseAddr("192.0.2.1"), 10, [32]byte{}, netip.Prefix{}}
	type sample struct {
		paths networkPaths
		err   error
	}
	snapshots := make(chan sample, 1)
	snapshots <- sample{networkPaths{path: {}}, nil}
	read := func() (networkPaths, error) {
		reads.Add(1)
		got := <-snapshots
		return got.paths, got.err
	}
	changes := make(chan struct{}, 10)
	cancel, err := watchPaths(subscribe, read, func() { changes <- struct{}{} }, 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	address, route := callbacks["NotifyUnicastIpAddressChange"], callbacks["NotifyRouteChange2"]
	if address == nil || route == nil {
		t.Fatal("missing subscription")
	}
	send := func(fn func(uintptr), kind uintptr, s sample, want bool) {
		t.Helper()
		snapshots <- s
		fn(kind)
		delay := 30 * time.Millisecond
		if want {
			delay = time.Second
		}
		select {
		case <-changes:
			if !want {
				t.Fatal("spurious path change")
			}
		case <-time.After(delay):
			if want {
				t.Fatal("missed path change")
			}
		}
	}
	address(3)
	send(address, 1, sample{networkPaths{path: {}}, nil}, false)
	send(route, 2, sample{nil, errors.New("read failed")}, false)
	send(route, 1, sample{networkPaths{path: {}}, nil}, false)
	path.metric++
	send(route, 0, sample{networkPaths{path: {}}, nil}, true)
	path.gateway = netip.MustParseAddr("192.0.2.254")
	send(route, 1, sample{networkPaths{path: {}}, nil}, true)
	path.source = netip.MustParsePrefix("192.0.2.3/24")
	send(address, 0, sample{networkPaths{path: {}}, nil}, true)
	send(address, 2, sample{networkPaths{}, nil}, true)
	send(route, 1, sample{networkPaths{path: {}}, nil}, true)
	// Never wait for the snapshot or the consumer on the IP Helper thread.
	returned := make(chan struct{})
	go func() {
		for range 1000 {
			route(0)
			address(2)
		}
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("callback blocked")
	}
	until := time.Now().Add(time.Second)
	for reads.Load() < 10 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if reads.Load() != 10 {
		t.Fatal("missing snapshot or duplicate reads", reads.Load())
	}
	cancel()
	cancel()
	snapshots <- sample{networkPaths{}, nil}
	address(1)
	select {
	case <-changes:
		t.Fatal("delivered after unsubscribe")
	case <-time.After(30 * time.Millisecond):
	}
	if cancels.Load() != 2 || reads.Load() != 10 {
		t.Fatal(cancels.Load(), reads.Load())
	}
}

func TestPathPartialRegistration(t *testing.T) {
	injected := errors.New("route unavailable")
	releases := 0
	subscribe := func(name string, fn func(uintptr)) (func(), error) {
		if name == "NotifyRouteChange2" {
			return nil, injected
		}
		return func() { releases++ }, nil
	}
	cancel, err := watchPaths(subscribe, func() (networkPaths, error) { return nil, nil }, func() { t.Error("partial watch") }, time.Millisecond)
	if cancel != nil || !errors.Is(err, injected) || releases != 1 {
		t.Fatal(err, releases)
	}
}

func TestNetworkFallbackComparesEffectivePaths(t *testing.T) {
	var prev NetworkSnapshot
	a := networkPath{luid: 1, metric: 20}
	b := networkPath{luid: 2, metric: 10}
	for i, tc := range []struct {
		paths       networkPaths
		up, changed bool
	}{
		{networkPaths{a: {}, b: {}}, true, false},
		{networkPaths{b: {}, a: {}}, true, false},
		{networkPaths{b: {}}, true, true},
		{nil, false, true},
		{networkPaths{}, false, false},
		{networkPaths{a: {}}, true, true},
	} {
		up, changed := prev.observe(tc.paths)
		if up != tc.up || changed != tc.changed {
			t.Fatal(i, up, changed)
		}
	}
}

func TestUplinkMigrationAndDNSChange(t *testing.T) {
	old := networkPath{luid: 10, source: netip.MustParsePrefix("10.0.0.2/24")}
	next := networkPath{luid: 11, source: netip.MustParsePrefix("10.1.0.2/24")}
	var paths NetworkSnapshot
	paths.observe(networkPaths{old: {}})
	dns := old
	dns.dns[1] = 3
	if _, changed := paths.observe(networkPaths{dns: {}}); !changed {
		t.Fatal("DNS-only change ignored")
	}
	if paths.NeedsRebind(10) {
		t.Fatal("same interface")
	}
	paths.observe(networkPaths{old: {}, next: {}})
	if paths.NeedsRebind(10) {
		t.Fatal("both links still working")
	}
	paths.observe(networkPaths{next: {}})
	if !paths.NeedsRebind(10) || paths.NeedsRebind(0) {
		t.Fatal("identity mismatch not detected")
	}
	paths.observe(nil)
	if paths.NeedsRebind(10) {
		t.Fatal("no alternative route")
	}
}

func TestSplitDefaultsMustShareAdapterAndFamily(t *testing.T) {
	halves := splitDefaults{}
	halves.add(7, netip.MustParsePrefix("0.0.0.0/1"))
	halves.add(8, netip.MustParsePrefix("128.0.0.0/1"))
	halves.add(7, netip.MustParsePrefix("8000::/1"))
	halves.add(7, netip.MustParsePrefix("128.0.0.0/2"))
	if halves.covers(7, 32) || halves.covers(7, 128) || halves.covers(8, 32) {
		t.Fatal("combined unrelated routes")
	}
	halves.add(7, netip.MustParsePrefix("128.0.0.0/1"))
	halves.add(7, netip.MustParsePrefix("::/1"))
	if !halves.covers(7, 32) || !halves.covers(7, 128) {
		t.Fatal("ignored def1 tunnel")
	}
}

func TestIdenticalGatewayDoesNotHideNewHalfDefaults(t *testing.T) {
	whole := networkPath{luid: 7, source: netip.MustParsePrefix("10.0.0.2/24"), gateway: netip.MustParseAddr("10.0.0.1"), destination: netip.MustParsePrefix("0.0.0.0/0")}
	low, high := whole, whole
	low.destination = netip.MustParsePrefix("0.0.0.0/1")
	high.destination = netip.MustParsePrefix("128.0.0.0/1")
	initial := networkPaths{whole: {}}
	added := networkPaths{whole: {}, low: {}, high: {}}
	var n NetworkSnapshot
	n.observe(initial)
	if _, changed := n.observe(added); !changed {
		t.Fatal("def1 addition lost")
	}
	if _, changed := n.observe(added); changed {
		t.Fatal("identical snapshot")
	}
	if _, changed := n.observe(initial); !changed {
		t.Fatal("def1 removal lost")
	}
}
