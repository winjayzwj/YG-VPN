package platform

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var wininet = windows.NewLazySystemDLL("wininet.dll")

type internetOption struct {
	ID    uint32
	Value [8 / unsafe.Sizeof(uintptr(0))]uintptr
}

func (o *internetOption) strPtr() *uint16 {
	return *(**uint16)(unsafe.Pointer(&o.Value[0]))
}

type optionList struct {
	Size         uint32
	Connection   *uint16
	Count, Error uint32
	Options      *internetOption
}
type winProxy struct{ key registry.Key }

func queryProxyOptions(opts *[2]internetOption) error {
	list := optionList{Count: 2, Options: &opts[0]}
	list.Size = uint32(unsafe.Sizeof(list))
	size := list.Size
	ok, _, e := wininet.NewProc("InternetQueryOptionW").Call(0, 75, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&size)))
	runtime.KeepAlive(opts)
	if ok == 0 {
		return winerr("read LAN proxy", e)
	}
	return nil
}

func (o *internetOption) takeString() string {
	ptr := o.strPtr()
	if ptr == nil {
		return ""
	}
	defer kernel.NewProc("GlobalFree").Call(uintptr(unsafe.Pointer(ptr)))
	return windows.UTF16PtrToString(ptr)
}

func (p winProxy) snapshot() (proxyState, error) {
	opts := [2]internetOption{{ID: 10}, {ID: 2}} // FLAGS_UI and SERVER.
	if err := queryProxyOptions(&opts); err != nil {
		return proxyState{}, err
	}
	return proxyState{Flags: uint32(opts[0].Value[0]), Server: opts[1].takeString()}, nil
}

// These fields belong to the user or another manager. Read only on
// acquisition, never pass either of them to InternetSetOption.
func (winProxy) policyHash() ([32]byte, error) {
	opts := [2]internetOption{{ID: 3}, {ID: 4}} // PROXY_BYPASS and AUTOCONFIG_URL.
	if err := queryProxyOptions(&opts); err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256([]byte(opts[0].takeString() + "\x00" + opts[1].takeString())), nil
}

func ProxyActive(endpoint string) (bool, error) {
	current, err := (winProxy{}).snapshot()
	if err != nil {
		return false, err
	}
	return current.active(endpoint)
}
func (p winProxy) set(state proxyState) error {
	server, e := syscall.UTF16PtrFromString(state.Server)
	if e != nil {
		return e
	}
	opts := [2]internetOption{{ID: 1}, {ID: 2}}
	opts[0].Value[0] = uintptr(state.Flags)
	opts[1].Value[0] = uintptr(unsafe.Pointer(server))
	list := optionList{Count: 2, Options: &opts[0]}
	list.Size = uint32(unsafe.Sizeof(list))
	ok, _, e := wininet.NewProc("InternetSetOptionW").Call(0, 75, uintptr(unsafe.Pointer(&list)), uintptr(list.Size))
	runtime.KeepAlive(server)
	if ok == 0 {
		return winerr("write LAN proxy", e)
	}
	return nil
}
func (p winProxy) refresh() error {
	for _, id := range []uintptr{39, 37} {
		if ok, _, e := wininet.NewProc("InternetSetOptionW").Call(0, id, 0, 0); ok == 0 {
			return winerr("refresh LAN proxy", e)
		}
	}
	return nil
}
func (p winProxy) receipt() (*proxyReceipt, error) {
	raw, _, e := p.key.GetBinaryValue("ProxyReceiptV1")
	if errors.Is(e, registry.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var r proxyReceipt
	if e = json.Unmarshal(raw, &r); e != nil {
		return nil, e
	}
	if r.Applied.Flags != 3 || !validEndpoint(r.Applied.Server) {
		return nil, errors.New("invalid saved system proxy receipt")
	}
	return &r, nil
}
func (p winProxy) save(r *proxyReceipt) error {
	var e error
	if r == nil {
		e = p.key.DeleteValue("ProxyReceiptV1")
	} else {
		var b []byte
		b, e = json.Marshal(r)
		if e == nil {
			e = p.key.SetBinaryValue("ProxyReceiptV1", b)
		}
	}
	if e != nil {
		return e
	}
	if status, _, _ := advapi.NewProc("RegFlushKey").Call(uintptr(p.key)); status != 0 {
		return syscall.Errno(status)
	}
	return nil
}
func CaptureProxyConsent() *ProxyConsent { return captureProxyConsent(winProxy{}) }

// An enabled but temporarily idle manual proxy must not be taken over
// implicitly by binding our own listener at its address.
func SystemProxyPorts() ([]int, error) {
	current, err := (winProxy{}).snapshot()
	if err != nil {
		return nil, errors.New("无法检查 Windows 代理端口，已停止启动")
	}
	return current.localPorts(), nil
}

func (l *ProxyLease) Apply(endpoint string, consent *ProxyConsent, ownedIPv4Ports ...int) error {
	if !validEndpoint(endpoint) {
		return errors.New("system proxy must be a loopback IP and port")
	}
	return withProxyStore(proxyWriteAccess, true, func(s winProxy) error {
		return l.applyWatched(s, &proxyWatch, startProxyGuard, endpoint, consent, ownedIPv4Ports)
	})
}

const proxyWriteAccess = registry.QUERY_VALUE | registry.SET_VALUE

// Startup and idle recovery can outlive the old owner. An existing lease or
// watchdog must not release a later desktop's receipt.
func RecoverStartupProxy() (ProxyLease, error) {
	var lease ProxyLease
	err := withProxyStore(proxyWriteAccess, false, func(s winProxy) error { return lease.change(s, "", false) })
	return lease, err
}
func RestoreProxy() error { return (*ProxyLease)(nil).Restore() }
func (l *ProxyLease) Restore() error {
	return withProxyStore(proxyWriteAccess, false, func(s winProxy) error {
		if l != nil && l.owner == "" {
			return nil
		}
		return l.change(s, "", false)
	})
}

func withProxyStore(access uint32, create bool, op func(winProxy) error) error {
	sid, e := userSID()
	if e != nil {
		return e
	}
	lock, e := windows.CreateMutex(nil, false, wide(`Global\YG-VPN-Proxy-`+sid))
	if lock == 0 {
		return e
	}
	defer windows.CloseHandle(lock)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	wait, e := windows.WaitForSingleObject(lock, 10000)
	if e != nil {
		return e
	}
	if wait != 0 && wait != 0x80 {
		return errors.New("system proxy is busy")
	}
	defer windows.ReleaseMutex(lock)
	const path = `Software\YG VPN\Desktop`
	var k registry.Key
	if create {
		k, _, e = registry.CreateKey(registry.CURRENT_USER, path, access)
	} else {
		k, e = registry.OpenKey(registry.CURRENT_USER, path, access)
		if errors.Is(e, registry.ErrNotExist) && access == proxyWriteAccess {
			return nil
		}
	}
	if e != nil {
		return e
	}
	defer k.Close()
	return op(winProxy{key: k})
}
