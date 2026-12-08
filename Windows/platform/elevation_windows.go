package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Verify both the registered command and who can change or start it before UAC.
// Repeat inside the SCM process so a permissive existing service cannot bypass consent.
func verifyRegisteredService(root string) error {
	m, e := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if e != nil {
		return e
	}
	defer windows.CloseServiceHandle(m)
	h, e := windows.OpenService(m, wide(serviceName), windows.SERVICE_QUERY_CONFIG|windows.READ_CONTROL)
	if e != nil {
		return e
	}
	defer windows.CloseServiceHandle(h)
	s := mgr.Service{Handle: h, Name: serviceName}
	cfg, e := s.Config()
	if e != nil {
		return e
	}
	command := "\"" + filepath.Join(root, "YG-VPN.exe") + "\" --tun-service"
	if cfg.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || cfg.StartType != windows.SERVICE_DEMAND_START || !strings.EqualFold(cfg.ServiceStartName, "LocalSystem") || !strings.EqualFold(cfg.BinaryPathName, command) || len(cfg.Dependencies) != 0 {
		return errors.New("TUN service registration does not match the protected installation")
	}
	sd, e := windows.GetSecurityInfo(h, windows.SE_SERVICE, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return e
	}
	return protectedACL(sd, serviceName, windows.SERVICE_CHANGE_CONFIG|windows.SERVICE_START|windows.GENERIC_EXECUTE)
}

var tunGrant struct {
	sync.Mutex
	servicePID uint32
}

// RequestTUNElevation starts the demand-start service installed by an administrator.
// The desktop remains unprivileged. The service owns every elevated TUN operation.
// Invoke only from an explicit user action. SCM looks up the fixed service name in HKLM.
func RequestTUNElevation() error {
	type shellExecuteInfo struct {
		Size, Mask                        uint32
		Wnd                               uintptr
		Verb, File, Parameters, Directory *uint16
		Show                              int32
		Instance, IDList                  uintptr
		Class                             *uint16
		ClassKey                          uintptr
		HotKey                            uint32
		Icon, Process                     uintptr
	}
	tunGrant.Lock()
	defer tunGrant.Unlock()
	root, e := installRoot()
	if e != nil {
		return e
	}
	if e := verifyRegisteredService(root); e != nil {
		return winerr("verify TUN service", e)
	}
	status, e := tunServiceStatus()
	if e != nil {
		return e
	}
	if status.State == svc.Running {
		if status.ProcessId != 0 && status.ProcessId == tunGrant.servicePID {
			return nil
		}
		return errors.New("TUN 服务已由其他桌面实例启动")
	}
	sid, e := userSID()
	if e != nil {
		return e
	}
	dir, e := windows.GetSystemDirectory()
	if e != nil {
		return e
	}
	info := shellExecuteInfo{Mask: 0x40 | 0x400 | 0x100, Verb: wide("runas"), File: wide(filepath.Join(dir, "sc.exe")), Parameters: wide("start YGVPN-TUN " + sid + " " + strconv.Itoa(os.Getpid())), Directory: wide(dir)}
	info.Size = uint32(unsafe.Sizeof(info))
	ok, _, e := shell32.NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		return winerr("authorize TUN service", e)
	}
	h := syscall.Handle(info.Process)
	defer syscall.CloseHandle(h)
	if _, e := syscall.WaitForSingleObject(h, syscall.INFINITE); e != nil {
		return e
	}
	var code uint32
	if e := syscall.GetExitCodeProcess(h, &code); e != nil {
		return e
	}
	if code != 0 {
		return fmt.Errorf("start YGVPN-TUN service: %w", syscall.Errno(code))
	}
	deadline := time.Now().Add(8 * time.Second)
	for {
		st, e := tunServiceStatus()
		if e != nil {
			return e
		}
		if st.State == svc.Running && st.ProcessId != 0 {
			tunGrant.servicePID = st.ProcessId
			return nil
		}
		if st.State == svc.Stopped {
			return fmt.Errorf("TUN service stopped during authorization (Windows status %d)", st.Win32ExitCode)
		}
		if time.Now().After(deadline) {
			return errors.New("TUN service startup timed out")
		}
		time.Sleep(100 * time.Millisecond)
	}
}
