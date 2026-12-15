package platform

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	wininet      = windows.NewLazySystemDLL("wininet.dll")
	readOptions  = wininet.NewProc("InternetQueryOptionW")
	writeOptions = wininet.NewProc("InternetSetOptionW")
	freeOption   = kernel.NewProc("GlobalFree")
)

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
	key       registry.Key
	initial   *settingsWatch
	listeners *[2][]byte
}

func queryProxyOptions(opts []internetOption) error {
	list := optionList{Count: uint32(len(opts)), Options: &opts[0]}
	list.Size = uint32(unsafe.Sizeof(list))
	size := list.Size
	ok, _, e := readOptions.Call(0, 75, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&size)))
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
	defer freeOption.Call(uintptr(unsafe.Pointer(ptr)))
	return windows.UTF16PtrToString(ptr)
}

func (p winProxy) snapshot() (proxyState, error) {
	opts := []internetOption{{ID: 10}, {ID: 2}} // FLAGS_UI and SERVER.
	if err := queryProxyOptions(opts); err != nil {
		return proxyState{}, err
	}
	return proxyState{Flags: uint32(opts[0].Value[0]), Server: opts[1].takeString()}, nil
}

// One WinINet query for the consent boundary. PAC and bypass values
// never enter a receipt on disk or an InternetSetOption call.
func readProxyPolicy() (proxyState, [32]byte, int, error) {
	opts := []internetOption{{ID: 10}, {ID: 2}, {ID: 3}, {ID: 4}}
	if err := queryProxyOptions(opts); err != nil {
		return proxyState{}, [32]byte{}, 0, err
	}
	state := proxyState{Flags: uint32(opts[0].Value[0]), Server: opts[1].takeString()}
	bypass := opts[2].takeString()
	return state, sha256.Sum256([]byte(bypass + "\x00" + opts[3].takeString())), webBypass(bypass), nil
}

func (winProxy) snapshotPolicy() (proxyState, [32]byte, error) {
	state, hash, _, err := readProxyPolicy()
	return state, hash, err
}

func (p winProxy) claimPolicy() (proxyState, [32]byte, error) {
	// A guard armed only after the watchdog starts cannot detect an
	// intervening handoff that has already returned to its old value.
	if p.initial == nil {
		return proxyState{}, [32]byte{}, ErrProxyYielded
	}
	state, hash, bypassed, err := readProxyPolicy()
	if err == nil && bypassed == skipWeb {
		err = ErrProxyYielded
	}
	return state, hash, err
}

func ProxyActive(endpoint string) (bool, error) {
	current, _, bypassed, err := readProxyPolicy()
	if err != nil {
		return false, err
	}
	active, err := current.active(endpoint)
	if active && bypassed != 0 {
		return false, ErrProxyBypassed
	}
	return active, err
}

type settingsWatch struct {
	key         registry.Key
	connections registry.Key
	event       windows.Handle
	used        bool
}

func (w settingsWatch) arm() error {
	const flags = windows.REG_NOTIFY_CHANGE_LAST_SET | windows.REG_NOTIFY_THREAD_AGNOSTIC
	if w.connections != 0 {
		// A one-use guard watches values, not activity in unrelated Internet Settings subtrees.
		if err := windows.RegNotifyChangeKeyValue(windows.Handle(w.connections), false, flags, w.event, true); err != nil {
			return err
		}
	}
	return windows.RegNotifyChangeKeyValue(windows.Handle(w.key), w.connections == 0, flags, w.event, true)
}

func (w settingsWatch) close() {
	if w.connections != 0 {
		w.connections.Close()
	}
	w.key.Close()
	windows.CloseHandle(w.event)
}

func watchSettings(guard bool) (settingsWatch, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.NOTIFY)
	if err != nil {
		return settingsWatch{}, err
	}
	event, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		key.Close()
		return settingsWatch{}, err
	}
	w := settingsWatch{key: key, event: event}
	if guard {
		w.connections, err = registry.OpenKey(key, `Connections`, registry.NOTIFY)
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			w.close()
			return settingsWatch{}, err
		}
	}
	if err = w.arm(); err != nil {
		w.close()
	}
	return w, err
}

// Notifications accelerate the ordinary ownership check. Polling continues if registration fails.
func ProxyChanges(ctx context.Context) <-chan struct{} {
	w, err := watchSettings(false)
	if err != nil {
		return nil
	}
	changes := make(chan struct{}, 1)
	go func() {
		defer w.close()
		done := make(chan struct{})
		stop := context.AfterFunc(ctx, func() { windows.SetEvent(w.event); close(done) })
		defer func() {
			if !stop() {
				<-done
			}
		}()
		for ctx.Err() == nil {
			if _, err := windows.WaitForSingleObject(w.event, windows.INFINITE); err != nil || ctx.Err() != nil {
				return
			}
			err := w.arm()
			select {
			case changes <- struct{}{}:
			default:
			}
			if err != nil {
				return
			}
		}
	}()
	return changes
}

func (p winProxy) set(w proxyWrite) error {
	state := w.to
	server, e := syscall.UTF16PtrFromString(state.Server)
	if e != nil {
		return e
	}
	opts := [2]internetOption{{ID: 1}, {ID: 2}}
	opts[0].Value[0] = uintptr(state.Flags)
	opts[1].Value[0] = uintptr(unsafe.Pointer(server))
	list := optionList{Count: 2, Options: &opts[0]}
	list.Size = uint32(unsafe.Sizeof(list))
	// Resolve and allocate before the last check. WinINet has no conditional setter.
	if err := writeOptions.Find(); err != nil {
		return err
	}
	notice := p.initial
	if notice == nil || notice.used {
		fresh, err := watchSettings(true)
		if err != nil {
			return err
		}
		defer fresh.close()
		notice = &fresh
	}
	notice.used = true
	if err := w.check(p, func() (bool, error) {
		status, err := windows.WaitForSingleObject(notice.event, 0)
		return status != uint32(windows.WAIT_TIMEOUT), err
	}); err != nil {
		return err
	}
	ok, _, e := writeOptions.Call(0, 75, uintptr(unsafe.Pointer(&list)), uintptr(list.Size))
	runtime.KeepAlive(server)
	if ok == 0 {
		return winerr("write LAN proxy", e)
	}
	return nil
}
func (p winProxy) refresh() error {
	for _, id := range []uintptr{39, 37} {
		if ok, _, e := writeOptions.Call(0, id, 0, 0); ok == 0 {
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
	return p.flush()
}

func (p winProxy) flush() error {
	if status, _, _ := advapi.NewProc("RegFlushKey").Call(uintptr(p.key)); status != 0 {
		return syscall.Errno(status)
	}
	return nil
}

const proxyOptOut = "ProxyAutoBlocked"

func (p winProxy) autoBlocked() (bool, error) {
	v, _, err := p.key.GetIntegerValue(proxyOptOut)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	return v != 0, err
}

func (p winProxy) blockAuto(blocked bool) error {
	if current, err := p.autoBlocked(); err == nil && current == blocked {
		return nil
	}
	var err error
	if blocked {
		err = p.key.SetDWordValue(proxyOptOut, 1)
	} else {
		err = p.key.DeleteValue(proxyOptOut)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
	}
	if err != nil {
		return err
	}
	return p.flush()
}

func (l *ProxyLease) BlockAuto() error {
	l.yield()
	return withProxyStore(proxyWriteAccess, true, func(s winProxy) error { return s.blockAuto(true) })
}

func (l *ProxyLease) Relinquish(endpoint string) error {
	return withProxyStore(proxyWriteAccess, false, func(s winProxy) error {
		return l.relinquish(s, endpoint)
	})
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
	store := winProxy{key: k}
	// Include changes while waiting for the watchdog, durable receipt and PID queries.
	if access == proxyWriteAccess {
		if watch, err := watchSettings(true); err == nil {
			defer watch.close()
			store.initial = &watch
		}
	}
	return op(store)
}
