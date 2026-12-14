package platform

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var appWindow struct {
	sync.Mutex
	pid     uint32
	process windows.Handle
	started time.Time
	search  windowSearch
}

type windowSearch struct {
	pid   uint32
	found windows.HWND
}

var findWindow = windows.NewCallback(func(wnd windows.HWND, _ uintptr) uintptr {
	var pid uint32
	if _, e := windows.GetWindowThreadProcessId(wnd, &pid); e == nil && pid == appWindow.search.pid && windows.IsWindowVisible(wnd) {
		appWindow.search.found = wnd
		return 0
	}
	return 1
})

func ownedWindow() windows.HWND {
	if appWindow.process == 0 {
		return 0
	}
	if state, e := windows.WaitForSingleObject(appWindow.process, 0); e != nil || state != uint32(windows.WAIT_TIMEOUT) {
		windows.CloseHandle(appWindow.process)
		appWindow.process = 0
		return 0
	}
	return findProcessWindow(appWindow.pid)
}

// appWindow must be locked while EnumWindows uses the callback scratch space.
func findProcessWindow(pid uint32) windows.HWND {
	appWindow.search = windowSearch{pid: pid}
	_ = windows.EnumWindows(findWindow, nil)
	return appWindow.search.found
}
func ActivateNativeWindow(pid uint32) {
	appWindow.Lock()
	defer appWindow.Unlock()
	if wnd := findProcessWindow(pid); wnd != 0 {
		user32.NewProc("ShowWindowAsync").Call(uintptr(wnd), 9)
		user32.NewProc("SetForegroundWindow").Call(uintptr(wnd))
	}
}

func closeAppWindow() {
	appWindow.Lock()
	defer appWindow.Unlock()
	if hwnd := ownedWindow(); hwnd != 0 {
		user32.NewProc("PostMessageW").Call(uintptr(hwnd), 0x10, 0, 0)
	}
	if appWindow.process != 0 {
		windows.CloseHandle(appWindow.process)
		appWindow.process = 0
	}
}

// OpenWindow activates our Edge app window or launches it using its own browser profile.
// A machine without a system installation of Edge opens the same authenticated URL in its browser.
func OpenWindow(localURL string) error {
	if !validWindowURL(localURL) {
		return errors.New("expected loopback HTTP UI URL with explicit port")
	}
	if IsElevated() {
		return errors.New("open the desktop as a standard user")
	}
	appWindow.Lock()
	defer appWindow.Unlock()
	if wnd := ownedWindow(); wnd != 0 {
		user32.NewProc("ShowWindowAsync").Call(uintptr(wnd), 9)
		user32.NewProc("SetForegroundWindow").Call(uintptr(wnd))
		return nil
	}
	if appWindow.process != 0 && time.Since(appWindow.started) < 3*time.Second {
		return nil
	}
	dir, e := windows.GetSystemDirectory()
	if e != nil {
		return e
	}
	var launchErr error
	for _, folder := range []*windows.KNOWNFOLDERID{windows.FOLDERID_ProgramFilesX86, windows.FOLDERID_ProgramFiles} {
		pf, e := windows.KnownFolderPath(folder, 0)
		if e != nil {
			continue
		}
		exe := filepath.Join(pf, "Microsoft", "Edge", "Application", "msedge.exe")
		resolved, e := filepath.EvalSymlinks(exe)
		if e != nil || !filepath.IsAbs(exe) || !strings.EqualFold(exe, resolved) {
			continue
		}
		info, e := os.Stat(exe)
		if e != nil || !info.Mode().IsRegular() {
			continue
		}
		local, e := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
		if e != nil {
			launchErr = e
			break
		}
		cmd := exec.Command(exe, "--no-first-run", "--disable-extensions", "--user-data-dir="+filepath.Join(local, "YG VPN", "Window"), "--app="+localURL)
		cmd.Dir = dir
		if e = cmd.Start(); e != nil {
			launchErr = e
			continue
		}
		if appWindow.process == 0 {
			appWindow.pid = uint32(cmd.Process.Pid)
			appWindow.process, _ = windows.OpenProcess(windows.SYNCHRONIZE, false, appWindow.pid)
			appWindow.started = time.Now()
		}
		go cmd.Wait()
		return nil
	}
	r, _, _ := shell32.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(wide("open"))), uintptr(unsafe.Pointer(wide(localURL))), 0, uintptr(unsafe.Pointer(wide(dir))), 1)
	if r <= 32 {
		return errors.Join(launchErr, fmt.Errorf("open browser: ShellExecuteW status %d", r))
	}
	return nil
}
