package platform

import (
	"net"
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

// Lives only on the temporary validation branch. Exercise live WinINet and a real receipt in a disposable VM.
func TestDisposableWinINetDisconnect(t *testing.T) {
	if os.Getenv("YG_DISPOSABLE_WINDOWS_RUNNER") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("requires a disposable Windows Actions runner")
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\YG VPN\CI-Proxy`, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { key.Close(); _ = registry.DeleteKey(registry.CURRENT_USER, `Software\YG VPN\CI-Proxy`) })
	settings := winProxy{key: key, owner: "ci"}
	original, err := settings.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := settings.set(original); err != nil {
			t.Error(err)
		}
		if err := settings.refresh(); err != nil {
			t.Error(err)
		}
	})
	checkWinINetHTTPS(t)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	endpoint := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port
	if err := settings.set(proxyState{Flags: 3, Server: endpoint}); err != nil {
		t.Fatal(err)
	}
	if err := settings.refresh(); err != nil {
		t.Fatal(err)
	}
	if err := changeProxy(settings, endpoint, port); err != nil {
		t.Fatal(err)
	}
	receipt, err := settings.receipt()
	if err != nil || receipt == nil || receipt.Before.Flags&proxyTypeProxy != 0 {
		t.Fatalf("old proxy was captured as a live external proxy: %#v, %v", receipt, err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := changeProxy(settings, ""); err != nil {
		t.Fatal(err)
	}
	after, err := settings.snapshot()
	if err != nil || after.Flags&proxyTypeProxy != 0 {
		t.Fatalf("manual proxy stayed enabled: %#v, %v", after, err)
	}
	if receipt, err := settings.receipt(); err != nil || receipt != nil {
		t.Fatalf("receipt was not cleared: %#v, %v", receipt, err)
	}
	checkWinINetHTTPS(t)
}

func checkWinINetHTTPS(t *testing.T) {
	t.Helper()
	const preconfigured = 0 // INTERNET_OPEN_TYPE_PRECONFIG reads the user's Windows Internet settings.
	session, _, err := wininet.NewProc("InternetOpenW").Call(uintptr(unsafe.Pointer(wide("YG-VPN-release-verification"))), preconfigured, 0, 0, 0)
	if session == 0 {
		t.Fatal(err)
	}
	closeHandle := wininet.NewProc("InternetCloseHandle")
	defer closeHandle.Call(session)
	const reloadNoCache = 0x80000000 | 0x04000000
	request, _, err := wininet.NewProc("InternetOpenUrlW").Call(session, uintptr(unsafe.Pointer(wide("https://github.com/"))), 0, 0, reloadNoCache, 0)
	if request == 0 {
		t.Fatalf("WinINet HTTPS request: %v", err)
	}
	defer closeHandle.Call(request)
	var status, size uint32
	size = 4
	ok, _, err := wininet.NewProc("HttpQueryInfoW").Call(request, 0x20000000|19, uintptr(unsafe.Pointer(&status)), uintptr(unsafe.Pointer(&size)), 0)
	if ok == 0 || status != 200 {
		t.Fatalf("WinINet HTTPS response status = %d, %v", status, err)
	}
	t.Log("WinINet HTTPS returned 200")
}
