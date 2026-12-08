package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const probeHost = "198.51.100.77:8081"
const probePath = "/yg-release-probe/"
const marker = "YG-MIHOMO-ORIGIN:"

func main() {
	var err error
	if os.Args[1] == "serve" {
		err = serve(os.Args[2])
	} else {
		err = check(os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func serve(state string) error {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, probePath) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, marker+r.URL.Path)
	}))
	defer origin.Close()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.WriteFile(state, []byte(strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)), 0600); err != nil {
		return err
	}
	return http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != probeHost {
			http.Error(w, "fixture accepts its reserved test origin only", 502)
			return
		}
		to, err := net.Dial("tcp4", origin.Listener.Addr().String())
		if err != nil {
			http.Error(w, "origin", 502)
			return
		}
		defer to.Close()
		from, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer from.Close()
		b.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		b.Flush()
		go io.Copy(to, b.Reader)
		io.Copy(from, to)
	}))
}
func check(path string) error {
	u := "http://" + probeHost + probePath + path
	d := syscall.NewLazyDLL("wininet.dll")
	wide := func(s string) uintptr { return uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(s))) }
	h, _, e := d.NewProc("InternetOpenW").Call(wide("YG acceptance"), 0, 0, 0, 0)
	if h == 0 {
		return e
	}
	defer d.NewProc("InternetCloseHandle").Call(h)
	var ms uint32 = 7000
	for _, opt := range []uintptr{2, 5, 6} {
		d.NewProc("InternetSetOptionW").Call(h, opt, uintptr(unsafe.Pointer(&ms)), 4)
	}
	r, _, e := d.NewProc("InternetOpenUrlW").Call(h, wide(u), 0, 0, 0x84000000, 0)
	if r == 0 {
		return fmt.Errorf("WinINet open %s: %w", path, e)
	}
	defer d.NewProc("InternetCloseHandle").Call(r)
	var buf [256]byte
	var body []byte
	for len(body) < 1024 {
		var got uint32
		ok, _, e := d.NewProc("InternetReadFile").Call(r, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&got)))
		if ok == 0 {
			return e
		}
		if got == 0 {
			break
		}
		body = append(body, buf[:got]...)
	}
	if string(body) != marker+probePath+path {
		var code, sz uint32
		sz = 4
		d.NewProc("HttpQueryInfoW").Call(r, 0x20000000|19, uintptr(unsafe.Pointer(&code)), uintptr(unsafe.Pointer(&sz)), 0)
		return fmt.Errorf("unexpected fixture body for %s (HTTP %d, received %d bytes)", path, code, len(body))
	}
	fmt.Println("PASS WinINet -> selected Mihomo upstream -> fixture origin:", path)
	return nil
}
