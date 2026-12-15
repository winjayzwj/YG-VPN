package platform

import (
	"crypto/sha256"
	"net/netip"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var ipHelper = windows.NewLazySystemDLL("iphlpapi.dll")

func WatchNetwork(changed, dirty func()) (func(), error) {
	subscribe := func(name string, notify func(uintptr)) (func(), error) {
		return subscribeIP(name, notify, dirty)
	}
	return watchPaths(subscribe, readPaths, changed, 200*time.Millisecond)
}

// One subscription pair per desktop. No system calls on the IP Helper thread.
func subscribeIP(name string, notify func(uintptr), dirty func()) (func(), error) {
	subscribe := ipHelper.NewProc(name)
	cancel := ipHelper.NewProc("CancelMibChangeNotify2")
	if err := subscribe.Find(); err != nil {
		return nil, err
	}
	if err := cancel.Find(); err != nil {
		return nil, err
	}
	routes := name == "NotifyRouteChange2"
	callback := syscall.NewCallback(func(_ uintptr, row unsafe.Pointer, kind uintptr) uintptr {
		// Per-host route churn must not tear down unrelated UDP associations.
		if kind <= 2 {
			if routes && (row == nil || (*forwardRow)(row).prefixLength <= 1) || !routes && kind != 0 {
				dirty()
			}
		}
		notify(kind)
		return 0
	})
	var h windows.Handle
	r, _, _ := subscribe.Call(windows.AF_UNSPEC, callback, 0, 0, uintptr(unsafe.Pointer(&h)))
	if r != 0 {
		return nil, syscall.Errno(r)
	}
	return func() { cancel.Call(uintptr(h)) }, nil
}

func adapters() (*windows.IpAdapterAddresses, error) {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST
	size := uint32(15 * 1024)
	for {
		buf := make([]byte, size)
		head := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, head, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW && size > uint32(len(buf)) {
			continue
		}
		if err == windows.ERROR_NO_DATA || err == nil && size == 0 {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return head, nil
	}
}

// MIB_IPFORWARD_ROW2 from netioapi.h. Both SOCKADDR_INET unions are 28 bytes.
type forwardRow struct {
	luid                                       uint64
	index                                      uint32
	destination                                windows.RawSockaddrInet6
	prefixLength                               uint8
	nextHop                                    windows.RawSockaddrInet6
	sitePrefixLength                           uint8
	valid, preferred, metric, protocol         uint32
	loopback, autoconfigure, publish, immortal uint8
	age, origin                                uint32
}
type forwardTable struct {
	count uint32
	first forwardRow
}

var (
	getForwardTable = ipHelper.NewProc("GetIpForwardTable2")
	freeMibTable    = ipHelper.NewProc("FreeMibTable")
)

func forwardRoutes() (*forwardTable, error) {
	var table *forwardTable
	r, _, _ := getForwardTable.Call(windows.AF_UNSPEC, uintptr(unsafe.Pointer(&table)))
	if r != 0 {
		return nil, syscall.Errno(r)
	}
	if table == nil {
		return nil, syscall.EINVAL
	}
	return table, nil
}
func (t *forwardTable) release()           { freeMibTable.Call(uintptr(unsafe.Pointer(t))) }
func (t *forwardTable) rows() []forwardRow { return unsafe.Slice(&t.first, t.count) }

// Use the underlying default routes even while YG's more specific routes win.
func readPaths() (networkPaths, error) {
	head, err := adapters()
	if err != nil || head == nil {
		return nil, err
	}
	table, err := forwardRoutes()
	if err != nil {
		return nil, err
	}
	defer table.release()
	up := make(map[uint64]*windows.IpAdapterAddresses)
	for a := head; a != nil; a = a.Next {
		if a.OperStatus == windows.IfOperStatusUp && a.IfType != windows.IF_TYPE_SOFTWARE_LOOPBACK {
			up[a.Luid] = a
		}
	}
	paths := networkPaths{}
	rows := table.rows()
	halves := splitDefaults{}
	for i := range rows {
		r := &rows[i]
		if r.loopback != 0 || r.valid == 0 || up[r.luid] == nil {
			continue
		}
		switch r.prefixLength {
		case 0:
			paths.addRoute(up[r.luid], r)
		case 1:
			halves.add(r.luid, r.prefix())
		}
	}
	if len(halves) > 0 {
		for i := range rows {
			r := &rows[i]
			if r.prefixLength == 1 && r.loopback == 0 && r.valid != 0 && halves.covers(r.luid, r.prefix().Addr().BitLen()) {
				paths.addRoute(up[r.luid], r)
			}
		}
	}
	return paths, nil
}

func (r *forwardRow) prefix() netip.Prefix {
	var addr netip.Addr
	switch r.destination.Family {
	case windows.AF_INET:
		addr = netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(&r.destination)).Addr)
	case windows.AF_INET6:
		addr = netip.AddrFrom16(r.destination.Addr)
	default:
		return netip.Prefix{}
	}
	return netip.PrefixFrom(addr, int(r.prefixLength))
}

func (paths networkPaths) addRoute(a *windows.IpAdapterAddresses, r *forwardRow) {
	var gateway netip.Addr
	var metric uint32
	switch r.destination.Family {
	case windows.AF_INET:
		gateway = netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(&r.nextHop)).Addr)
		metric = a.Ipv4Metric
	case windows.AF_INET6:
		gateway = netip.AddrFrom16(r.nextHop.Addr)
		metric = a.Ipv6Metric
	default:
		return
	}
	name := windows.UTF16PtrToString(a.FriendlyName)
	dns := adapterDNS(a)
	for u := a.FirstUnicastAddress; u != nil; u = u.Next {
		if u.DadState != windows.IpDadStatePreferred {
			continue
		}
		if addr, ok := netip.AddrFromSlice(u.Address.IP()); ok {
			source := netip.PrefixFrom(addr, int(u.OnLinkPrefixLength))
			paths.add(name, networkPath{a.Luid, source, gateway, uint64(metric) + uint64(r.metric), dns, r.prefix().Masked()})
		}
	}
}

// Keep DNS suffixes and server addresses local. Their order is meaningful.
func adapterDNS(a *windows.IpAdapterAddresses) [32]byte {
	if a.DnsSuffix == nil && a.FirstDnsServerAddress == nil {
		return [32]byte{}
	}
	var b strings.Builder
	b.WriteString(strings.ToLower(windows.UTF16PtrToString(a.DnsSuffix)))
	for s := a.FirstDnsServerAddress; s != nil; s = s.Next {
		if addr, ok := netip.AddrFromSlice(s.Address.IP()); ok {
			b.WriteByte(0)
			b.WriteString(addr.Unmap().String())
		}
	}
	if b.Len() == 0 {
		return [32]byte{}
	}
	return sha256.Sum256([]byte(b.String()))
}
