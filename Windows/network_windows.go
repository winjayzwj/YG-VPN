//go:build windows

package main

import (
	"context"
	"errors"
	"golang.org/x/sys/windows"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func pingHost(parent context.Context, host string) (int64, error) {
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return 0, errors.New("无法解析节点地址")
	}
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return 0, err
	}
	// Numeric input on stdin keeps subscription content out of PowerShell source.
	const command = `$ip=[Net.IPAddress]::Parse([Console]::ReadLine()); $p=New-Object Net.NetworkInformation.Ping; try { $r=$p.Send($ip,2500); if ($r.Status -ne 'Success') { exit 1 }; [Console]::WriteLine($r.RoundtripTime) } finally { $p.Dispose() }`
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", command)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdin = strings.NewReader(ips[0].IP.String() + "\r\n")
	out, err := cmd.Output()
	if err != nil {
		return 0, errors.New("节点未回复 ICMP 探测")
	}
	return strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
}

func showError(msg string) {
	t, _ := windows.UTF16PtrFromString("意构加速")
	m, _ := windows.UTF16PtrFromString(msg)
	windows.MessageBox(0, m, t, 0x10)
}
