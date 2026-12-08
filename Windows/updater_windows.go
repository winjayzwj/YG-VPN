//go:build windows

package main

import (
	"errors"
	"golang.org/x/sys/windows"
	"path/filepath"
)

func runUpdate(v string) error {
	if !numericVersion.MatchString(v) {
		return errors.New("无效版本")
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return err
	}
	script := filepath.Join(pf, "YG VPN", "maintenance.ps1")
	ps, err := windows.UTF16PtrFromString(filepath.Join(sys, "WindowsPowerShell", "v1.0", "powershell.exe"))
	if err != nil {
		return err
	}
	args, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-UpdateVersion", v}))
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	cwd, _ := windows.UTF16PtrFromString(sys)
	return windows.ShellExecute(0, verb, ps, args, cwd, windows.SW_SHOWNORMAL)
}
