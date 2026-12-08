package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	kernel  = windows.NewLazySystemDLL("kernel32.dll")
	user32  = windows.NewLazySystemDLL("user32.dll")
	shell32 = windows.NewLazySystemDLL("shell32.dll")
	advapi  = windows.NewLazySystemDLL("advapi32.dll")
)

// Only fixed strings, OS paths and validated text reach the native APIs.
func wide(s string) *uint16           { return windows.StringToUTF16Ptr(s) }
func winerr(op string, e error) error { return fmt.Errorf("%s: %w", op, e) }
func IsElevated() bool                { return windows.GetCurrentProcessToken().IsElevated() }

func Seal(b []byte) ([]byte, error)   { return protect(b, false) }
func Unseal(b []byte) ([]byte, error) { return protect(b, true) }
func protect(b []byte, decrypt bool) ([]byte, error) {
	if uint64(len(b)) > 1<<30 {
		return nil, errors.New("DPAPI input too large")
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: unsafe.SliceData(b)}
	var out windows.DataBlob
	var err error
	if decrypt {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, winerr("current-user DPAPI", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	raw := unsafe.Slice(out.Data, out.Size)
	copied := append([]byte(nil), raw...)
	clear(raw)
	return copied, nil
}

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func startupCommand() (string, error) {
	exe, e := os.Executable()
	if e != nil {
		return "", e
	}
	if !filepath.IsAbs(exe) || strings.ContainsAny(exe, "\"\x00") {
		return "", errors.New("invalid executable path")
	}
	return "\"" + exe + "\"", nil
}
func SetAutostart(enabled bool) error {
	if enabled {
		cmd, e := startupCommand()
		if e != nil {
			return e
		}
		k, _, e := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
		if e != nil {
			return e
		}
		defer k.Close()
		return k.SetStringValue("YG VPN", cmd)
	}
	k, e := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if e == nil {
		defer k.Close()
		e = k.DeleteValue("YG VPN")
	}
	if errors.Is(e, registry.ErrNotExist) {
		return nil
	}
	return e
}
func GetAutostart() bool {
	cmd, e := startupCommand()
	if e != nil {
		return false
	}
	k, e := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if e != nil {
		return false
	}
	defer k.Close()
	v, kind, e := k.GetStringValue("YG VPN")
	return e == nil && kind == registry.SZ && strings.EqualFold(v, cmd)
}
