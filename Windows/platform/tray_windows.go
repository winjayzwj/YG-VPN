package platform

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const (
	trayMessage = 0x8001
	trayDestroy = 0x8002
)

type iconUpdate struct {
	action      uintptr
	title, body string
}

type point struct{ X, Y int32 }
type winMessage struct {
	Wnd     uintptr
	ID      uint32
	W, L    uintptr
	Time    uint32
	Point   point
	Private uint32
}
type wndClass struct {
	Style                         uint32
	Proc                          uintptr
	ClassExtra, WndExtra          int32
	Instance, Icon, Cursor, Brush uintptr
	Menu, Name                    *uint16
}
type notifyIcon struct {
	Size                uint32
	Wnd                 uintptr
	ID, Flags, Callback uint32
	Icon                uintptr
	Tip                 [128]uint16
	State, StateMask    uint32
	Info                [256]uint16
	Timeout             uint32
	InfoTitle           [64]uint16
	InfoFlags           uint32
	GUID                [16]byte
	BalloonIcon         uintptr
}
type Tray struct {
	mu        sync.Mutex
	actions   TrayActions
	label     string
	connected bool
	wnd, icon uintptr
	done      chan struct{}
	closeOnce sync.Once
	updates   chan iconUpdate
}

var (
	trays          sync.Map
	windowCallback = syscall.NewCallback(trayProc)
	restartMsg     uint32
	trayClass      = sync.OnceValue(func() error {
		restart, _, e := user32.NewProc("RegisterWindowMessageW").Call(uintptr(unsafe.Pointer(wide("TaskbarCreated"))))
		if restart == 0 {
			return e
		}
		restartMsg = uint32(restart)
		inst, _, _ := kernel.NewProc("GetModuleHandleW").Call(0)
		c := wndClass{Instance: inst, Proc: windowCallback, Name: wide("YG VPN Tray Window")}
		r, _, e := user32.NewProc("RegisterClassW").Call(uintptr(unsafe.Pointer(&c)))
		if r == 0 {
			return e
		}
		return nil
	})
)

func StartTray(a TrayActions) (*Tray, error) {
	if e := trayClass(); e != nil {
		return nil, e
	}
	t := &Tray{actions: a, label: "未连接", done: make(chan struct{}), updates: make(chan iconUpdate, 16)}
	ready := make(chan error, 1)
	go t.run(ready)
	if e := <-ready; e != nil {
		return nil, e
	}
	return t, nil
}
func (t *Tray) run(ready chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(t.done)
	inst, _, _ := kernel.NewProc("GetModuleHandleW").Call(0)
	wnd, _, e := user32.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(wide("YG VPN Tray Window"))), 0, 0, 0, 0, 0, 0, 0, 0, inst, 0)
	if wnd == 0 {
		ready <- winerr("create tray window", e)
		return
	}
	var icon uintptr
	if exe, e := os.Executable(); e == nil {
		shell32.NewProc("ExtractIconExW").Call(uintptr(unsafe.Pointer(wide(exe))), 0, 0, uintptr(unsafe.Pointer(&icon)), 1)
	}
	if icon != 0 {
		defer user32.NewProc("DestroyIcon").Call(icon)
	} else {
		icon, _, _ = user32.NewProc("LoadIconW").Call(0, 32512)
	}
	t.wnd, t.icon = wnd, icon
	trays.Store(wnd, t)
	defer trays.Delete(wnd)
	if e = t.notifyIcon(0, "", ""); e != nil {
		user32.NewProc("DestroyWindow").Call(wnd)
		ready <- e
		return
	}
	// Keep slow Explorer calls off the message thread and out of desktop locks.
	stopIcons, iconsDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(iconsDone)
		for {
			select {
			case <-stopIcons:
				return
			case n := <-t.updates:
				_ = t.notifyIcon(n.action, n.title, n.body)
			}
		}
	}()
	defer func() {
		if t.actions.Quit != nil {
			t.actions.Quit()
		}
		close(stopIcons)
		<-iconsDone
		_ = t.notifyIcon(2, "", "")
	}()
	ready <- nil
	var m winMessage
	for {
		r, _, _ := user32.NewProc("GetMessageW").Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		user32.NewProc("TranslateMessage").Call(uintptr(unsafe.Pointer(&m)))
		user32.NewProc("DispatchMessageW").Call(uintptr(unsafe.Pointer(&m)))
	}
}
func trayProc(wnd uintptr, msg uint32, w, l uintptr) uintptr {
	if v, ok := trays.Load(wnd); ok {
		t := v.(*Tray)
		switch msg {
		case restartMsg:
			_ = t.queueIcon(iconUpdate{})
			return 0
		case trayMessage:
			switch l {
			case 0x202:
				dispatch(t.actions.Show)
			case 0x205, 0x7b:
				t.menu()
			}
			return 0
		case wmPowerBroadcast, wmQueryEndSession, wmEndSession, wmClose:
			return t.actions.sessionMessage(msg, w, 4*time.Second)
		case trayDestroy:
			user32.NewProc("DestroyWindow").Call(wnd)
			return 0
		case 2:
			user32.NewProc("PostQuitMessage").Call(0)
			return 0
		}
	}
	r, _, _ := user32.NewProc("DefWindowProcW").Call(wnd, uintptr(msg), w, l)
	return r
}
func dispatch(f func()) {
	if f != nil {
		go f()
	}
}
func copyLabel(dst []uint16, s string) {
	raw := utf16.Encode([]rune(strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "�")))
	n := copy(dst[:len(dst)-1], raw)
	if n > 0 && dst[n-1] >= 0xd800 && dst[n-1] <= 0xdbff {
		dst[n-1] = 0
	}
}
func (t *Tray) notifyIcon(action uintptr, title, body string) error {
	t.mu.Lock()
	label := t.label
	t.mu.Unlock()
	n := notifyIcon{Wnd: t.wnd, ID: 1, Flags: 1 | 2 | 4, Callback: trayMessage, Icon: t.icon}
	n.Size = uint32(unsafe.Sizeof(n))
	copyLabel(n.Tip[:], "意构加速 · "+label)
	if title != "" || body != "" {
		n.Flags = 0x10 | 4
		n.InfoFlags = 1
		copyLabel(n.InfoTitle[:], title)
		copyLabel(n.Info[:], body)
	}
	ok, _, _ := shell32.NewProc("Shell_NotifyIconW").Call(action, uintptr(unsafe.Pointer(&n)))
	if ok == 0 {
		return errors.New("Windows notification area is unavailable")
	}
	return nil
}
func (t *Tray) menu() {
	menu, _, _ := user32.NewProc("CreatePopupMenu").Call()
	if menu == 0 {
		return
	}
	defer user32.NewProc("DestroyMenu").Call(menu)
	add := func(id, flags uintptr, label string) {
		user32.NewProc("AppendMenuW").Call(menu, flags, id, uintptr(unsafe.Pointer(wide(label))))
	}
	t.mu.Lock()
	label, connected := t.label, t.connected
	t.mu.Unlock()
	add(0, 1, label)
	add(1, 0, "显示 意构加速")
	if connected {
		add(3, 0, "断开连接")
	} else {
		add(2, 0, "连接")
	}
	add(4, 0, "退出 意构加速")
	var pt point
	user32.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&pt)))
	user32.NewProc("SetForegroundWindow").Call(t.wnd)
	id, _, _ := user32.NewProc("TrackPopupMenu").Call(menu, 0x102, uintptr(pt.X), uintptr(pt.Y), 0, t.wnd, 0)
	user32.NewProc("PostMessageW").Call(t.wnd, 0, 0, 0)
	switch id {
	case 1:
		dispatch(t.actions.Show)
	case 2:
		dispatch(t.actions.Connect)
	case 3:
		dispatch(t.actions.Disconnect)
	case 4:
		if t.actions.Quit != nil {
			t.actions.Quit()
		}
	}
}
func (t *Tray) SetStatus(label string, connected bool) {
	t.mu.Lock()
	label = strings.ReplaceAll(label, "\x00", "")
	if t.label == label && t.connected == connected {
		t.mu.Unlock()
		return
	}
	t.label = label
	t.connected = connected
	t.mu.Unlock()
	_ = t.queueIcon(iconUpdate{action: 1})
}
func (t *Tray) queueIcon(n iconUpdate) error {
	select {
	case <-t.done:
		return errors.New("tray closed")
	default:
	}
	select {
	case t.updates <- n:
		return nil
	default:
		return errors.New("notification queue full")
	}
}
func (t *Tray) Notify(title, msg string) error { return t.queueIcon(iconUpdate{1, title, msg}) }
func (t *Tray) Close() {
	if t == nil {
		return
	}
	t.closeOnce.Do(func() {
		select {
		case <-t.done:
			return
		default:
		}
		user32.NewProc("PostMessageW").Call(t.wnd, trayDestroy, 0, 0)
	})
	select {
	case <-t.done:
	case <-time.After(500 * time.Millisecond):
	}
}
