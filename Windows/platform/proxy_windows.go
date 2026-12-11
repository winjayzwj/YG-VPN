package platform

import (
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
type winProxy struct {
	key   registry.Key
	owner string
}
type ownedReceipt struct {
	proxyReceipt
	Owner string
}

func (p winProxy) snapshot() (proxyState, error) {
	opts := [2]internetOption{{ID: 10}, {ID: 2}} // FLAGS_UI includes user WPAD preference, SERVER.
	list := optionList{Count: 2, Options: &opts[0]}
	list.Size = uint32(unsafe.Sizeof(list))
	size := list.Size
	ok, _, e := wininet.NewProc("InternetQueryOptionW").Call(0, 75, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&size)))
	if ok == 0 {
		return proxyState{}, winerr("read LAN proxy", e)
	}
	server := ""
	if ptr := opts[1].strPtr(); ptr != nil {
		defer kernel.NewProc("GlobalFree").Call(uintptr(unsafe.Pointer(ptr)))
		server = windows.UTF16PtrToString(ptr)
	}
	return proxyState{Flags: uint32(opts[0].Value[0]), Server: server}, nil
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
		b, e = json.Marshal(ownedReceipt{*r, p.owner})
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
func ApplyProxy(endpoint string, ownedIPv4Ports ...int) error {
	if !validEndpoint(endpoint) {
		return errors.New("system proxy must be a loopback IP and port")
	}
	owner, err := ensureProxyWatchdog()
	if err != nil {
		return err
	}
	return updateProxy(endpoint, owner, "", ownedIPv4Ports...)
}
func RestoreProxy() error { return updateProxy("", "", "") }
func updateProxy(endpoint, owner, onlyOwner string, ownedIPv4Ports ...int) error {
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
	if endpoint == "" {
		k, e = registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE|registry.SET_VALUE)
		if errors.Is(e, registry.ErrNotExist) {
			return nil
		}
	} else {
		k, _, e = registry.CreateKey(registry.CURRENT_USER, path, registry.QUERY_VALUE|registry.SET_VALUE)
	}
	if e != nil {
		return e
	}
	defer k.Close()
	if onlyOwner != "" {
		raw, _, err := k.GetBinaryValue("ProxyReceiptV1")
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		var r ownedReceipt
		if err = json.Unmarshal(raw, &r); err != nil {
			return err
		}
		if r.Owner != onlyOwner {
			return nil
		}
	}
	return changeProxy(winProxy{k, owner}, endpoint, ownedIPv4Ports...)
}
