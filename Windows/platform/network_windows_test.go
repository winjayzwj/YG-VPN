package platform

import (
	"net/netip"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestPathForwardRow(t *testing.T) {
	// netioapi.h for both packaged architectures, without querying a real adapter.
	var r forwardRow
	if unsafe.Sizeof(r) != 104 || unsafe.Offsetof(forwardTable{}.first) != 8 || unsafe.Offsetof(r.nextHop) != 44 || unsafe.Offsetof(r.metric) != 84 || unsafe.Offsetof(r.loopback) != 92 {
		t.Fatal("MIB_IPFORWARD_TABLE2 layout mismatch")
	}
	raw := new(syscall.RawSockaddrAny)
	v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(raw))
	v4.Family = windows.AF_INET
	v4.Addr = [4]byte{192, 0, 2, 2}
	u := windows.IpAdapterUnicastAddress{
		Address:  windows.SocketAddress{Sockaddr: raw, SockaddrLength: int32(unsafe.Sizeof(*v4))},
		DadState: windows.IpDadStatePreferred, OnLinkPrefixLength: 24,
	}
	a := windows.IpAdapterAddresses{Luid: 7, Ipv4Metric: 4, FirstUnicastAddress: &u}
	r.metric = 10
	r.destination.Family = windows.AF_INET
	gw := (*windows.RawSockaddrInet4)(unsafe.Pointer(&r.nextHop))
	gw.Family = windows.AF_INET
	gw.Addr = [4]byte{192, 0, 2, 1}
	paths := networkPaths{}
	paths.addRoute(&a, &r)
	want := networkPath{7, netip.MustParsePrefix("192.0.2.2/24"), netip.MustParseAddr("192.0.2.1"), 14, [32]byte{}, netip.MustParsePrefix("0.0.0.0/0")}
	if _, ok := paths[want]; !ok {
		t.Fatal(paths)
	}
	clear(paths)
	u.DadState = windows.IpDadStateTentative
	paths.addRoute(&a, &r)
	if len(paths) != 0 {
		t.Fatal("accepted tentative address")
	}
}
