package platform

import (
	"errors"
	"sync"
	"syscall"
	"unsafe"
)

func userSID() (string, error) {
	token, e := syscall.OpenCurrentProcessToken()
	if e != nil {
		return "", e
	}
	defer token.Close()
	u, e := token.GetTokenUser()
	if e != nil {
		return "", e
	}
	return u.User.Sid.String()
}

// AcquireInstance signals the running desktop and returns primary=false on a second launch.
// onActivate may run before setup completes; the parent can queue Show until its UI is ready.
func AcquireInstance(onActivate func()) (release func(), primary bool, err error) {
	if IsElevated() {
		return nil, false, errors.New("请以普通用户启动意构加速，TUN 由系统服务单独授权")
	}
	sid, e := userSID()
	if e != nil {
		return nil, false, e
	}
	evt, _, e := kernel.NewProc("CreateEventW").Call(0, 0, 0, uintptr(unsafe.Pointer(wide(`Global\YG-VPN-Activate-`+sid))))
	if evt == 0 {
		return nil, false, winerr("create activation event", e)
	}
	signal := kernel.NewProc("SetEvent")
	if errors.Is(e, syscall.ERROR_ALREADY_EXISTS) {
		defer syscall.CloseHandle(syscall.Handle(evt))
		if ok, _, e := signal.Call(evt); ok == 0 {
			return nil, false, winerr("activate existing instance", e)
		}
		return func() {}, false, nil
	}
	stopping, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			if result, e := syscall.WaitForSingleObject(syscall.Handle(evt), syscall.INFINITE); e != nil || result != 0 {
				return
			}
			select {
			case <-stopping:
				return
			default:
			}
			if onActivate != nil {
				go onActivate()
			}
		}
	}()
	return sync.OnceFunc(func() {
		closeAppWindow()
		close(stopping)
		signal.Call(evt)
		<-done
		syscall.CloseHandle(syscall.Handle(evt))
	}), true, nil
}
