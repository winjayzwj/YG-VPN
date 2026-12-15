package platform

import (
	"errors"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var proxyTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

var _ listenerStore = winProxy{}

// Each native commit gets one short-lived TCP table per address family.
func (p winProxy) batchListeners() proxyStore {
	p.listeners = new([2][]byte)
	return p
}

func (p winProxy) proxyListenerOwner(ep netip.AddrPort) (uint32, error) {
	family, slot := uintptr(windows.AF_INET), 0
	if ep.Addr().Is6() {
		family, slot = windows.AF_INET6, 1
	}
	if p.listeners != nil && p.listeners[slot] != nil {
		return proxyListenerPID(p.listeners[slot], ep)
	}
	buf := make([]byte, 16<<10)
	for range 3 {
		size := uint32(len(buf))
		code, _, _ := proxyTCPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, 3, 0)
		if syscall.Errno(code) == windows.ERROR_INSUFFICIENT_BUFFER && size > uint32(len(buf)) && size <= 16<<20 {
			buf = make([]byte, size)
			continue
		}
		if code != 0 {
			return 0, syscall.Errno(code)
		}
		if size > uint32(len(buf)) {
			return 0, errors.New("invalid TCP listener table size")
		}
		if p.listeners != nil {
			p.listeners[slot] = buf[:size]
		}
		return proxyListenerPID(buf[:size], ep)
	}
	return 0, errors.New("TCP listener table changed repeatedly")
}

func (p winProxy) listener(endpoint string, requireChild bool) (uint32, uint64, error) {
	ep, err := netip.ParseAddrPort(endpoint)
	if err != nil || !ep.Addr().IsLoopback() || ep.Port() == 0 {
		return 0, 0, errors.New("invalid loopback listener")
	}
	pid, err := p.proxyListenerOwner(ep)
	if err != nil || pid == 0 {
		return 0, 0, err
	}
	access := uint32(windows.PROCESS_QUERY_LIMITED_INFORMATION)
	if requireChild {
		access = windows.PROCESS_QUERY_INFORMATION
	}
	h, err := windows.OpenProcess(access, false, pid)
	if err != nil {
		return 0, 0, err
	}
	defer windows.CloseHandle(h)
	if requireChild {
		var info windows.PROCESS_BASIC_INFORMATION
		if err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil); err != nil {
			return 0, 0, err
		}
		if info.InheritedFromUniqueProcessId != uintptr(windows.GetCurrentProcessId()) {
			return 0, 0, errors.New("proxy listener is not a desktop child")
		}
	}
	var created, exit, kernelTime, userTime windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exit, &kernelTime, &userTime); err != nil {
		return 0, 0, err
	}
	return pid, uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime), nil
}
