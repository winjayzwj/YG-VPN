package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

type tunCore struct {
	job, process windows.Handle
	pid          uint32
}

const coreReadyFile = "core.ready"

func (c *tunCore) alive() error {
	r, e := windows.WaitForSingleObject(c.process, 0)
	if e != nil {
		return e
	}
	if r == uint32(windows.WAIT_TIMEOUT) {
		return nil
	}
	var code uint32
	if e = windows.GetExitCodeProcess(c.process, &code); e != nil {
		return e
	}
	return fmt.Errorf("TUN core exited with code %d", code)
}
func (c *tunCore) close() {
	if c.job == 0 {
		return
	}
	// Mihomo handles os.Interrupt by removing its routes and adapter. The job
	// remains the crash fallback if orderly shutdown does not complete.
	if wait, _ := windows.WaitForSingleObject(c.process, 0); wait == uint32(windows.WAIT_TIMEOUT) {
		if ok, _, _ := kernel.NewProc("AttachConsole").Call(uintptr(c.pid)); ok != 0 {
			if ok, _, _ := kernel.NewProc("SetConsoleCtrlHandler").Call(0, 1); ok != 0 {
				if windows.GenerateConsoleCtrlEvent(windows.CTRL_C_EVENT, 0) == nil {
					windows.WaitForSingleObject(c.process, 3000)
				}
			}
			kernel.NewProc("FreeConsole").Call()
		}
	}
	windows.CloseHandle(c.job)
	c.job = 0
	windows.WaitForSingleObject(c.process, windows.INFINITE)
	windows.CloseHandle(c.process)
}
func launchTUNCore(exe, dir, cfg string) (*tunCore, error) {
	job, e := windows.CreateJobObject(nil, nil)
	if e != nil {
		return nil, e
	}
	owned := true
	defer func() {
		if owned {
			windows.CloseHandle(job)
		}
	}()
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, e = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); e != nil {
		return nil, e
	}
	attrs, e := windows.NewProcThreadAttributeList(2)
	if e != nil {
		return nil, e
	}
	defer attrs.Delete()
	// The job is assigned at process creation, even if the service crashes here.
	if e = attrs.Update(0x0002000d, unsafe.Pointer(&job), unsafe.Sizeof(job)); e != nil {
		return nil, e
	}
	var si windows.StartupInfoEx
	// Diagnostic build in a disposable VM, using only the synthetic test fixture.
	logFile, e := os.Create(filepath.Join(dir, "fixture-core.log"))
	if e != nil {
		return nil, e
	}
	defer logFile.Close()
	stdin, e := os.Open(os.DevNull)
	if e != nil {
		return nil, e
	}
	defer stdin.Close()
	self := windows.CurrentProcess()
	var handles [2]windows.Handle
	for i, f := range []*os.File{stdin, logFile} {
		if e = windows.DuplicateHandle(self, windows.Handle(f.Fd()), self, &handles[i], 0, true, windows.DUPLICATE_SAME_ACCESS); e != nil {
			return nil, e
		}
		defer windows.CloseHandle(handles[i])
	}
	if e = attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), unsafe.Sizeof(handles)); e != nil {
		return nil, e
	}
	si.StdInput, si.StdOutput, si.StdErr = handles[0], handles[1], handles[1]
	si.Flags = windows.STARTF_USESHOWWINDOW | windows.STARTF_USESTDHANDLES
	si.ShowWindow = windows.SW_HIDE
	si.Cb = uint32(unsafe.Sizeof(si))
	si.ProcThreadAttributeList = attrs.List()
	system, e := windows.GetSystemDirectory()
	if e != nil {
		return nil, e
	}
	windir := filepath.Dir(system)
	env := utf16.Encode([]rune(strings.Join([]string{
		"APPDATA=" + dir, "LOCALAPPDATA=" + dir, "PATH=" + system, "SystemRoot=" + windir,
		"TEMP=" + dir, "TMP=" + dir, "USERPROFILE=" + dir, "WINDIR=" + windir, "", "",
	}, "\x00")))
	cmd := windows.ComposeCommandLine([]string{exe, "-d", dir, "-f", cfg, "-post-up", "type nul > " + coreReadyFile})
	var pi windows.ProcessInformation
	e = windows.CreateProcess(wide(exe), wide(cmd), nil, nil, true, windows.CREATE_NEW_CONSOLE|windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT, &env[0], wide(dir), &si.StartupInfo, &pi)
	runtime.KeepAlive(job)
	if e != nil {
		return nil, e
	}
	windows.CloseHandle(pi.Thread)
	owned = false
	return &tunCore{job, pi.Process, pi.ProcessId}, nil
}
