package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const maxPipeMessage = 64 << 10
const serviceName = "YGVPN-TUN"

func pipeName(sid string, pid uint32) *uint16 {
	return wide(`\\.\pipe\YGVPN-TUN-v1-` + sid + "-" + strconv.FormatUint(uint64(pid), 10))
}
func writePipe(h windows.Handle, b []byte) error {
	if len(b) > maxPipeMessage {
		return errors.New("oversized TUN command")
	}
	var n uint32
	e := windows.WriteFile(h, b, &n, nil)
	if e == nil && int(n) != len(b) {
		return io.ErrShortWrite
	}
	return e
}

// Peek also detects peer death without leaving an uncancellable blocking ReadFile.
func readPipe(h windows.Handle) ([]byte, error) {
	var n uint32
	ok, _, e := kernel.NewProc("PeekNamedPipe").Call(uintptr(h), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0)
	if ok == 0 {
		return nil, e
	}
	if n == 0 {
		return nil, nil
	}
	if n > maxPipeMessage {
		return nil, errors.New("oversized TUN command")
	}
	b := make([]byte, n)
	if e = windows.ReadFile(h, b, &n, nil); e != nil {
		return nil, e
	}
	return b[:n], nil
}
func readLine(ctx context.Context, h windows.Handle) ([]byte, error) {
	var buf []byte
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		b, e := readPipe(h)
		if e != nil {
			return nil, e
		}
		buf = append(buf, b...)
		if len(buf) > maxPipeMessage {
			return nil, errors.New("oversized TUN command")
		}
		if len(buf) > 0 && buf[len(buf)-1] == '\n' {
			return bytes.TrimSuffix(buf, []byte("\n")), nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}
func primaryAdapter() (uint32, error) {
	var idx uint32
	// Local route-table query. No packets are sent.
	if e := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: [4]byte{1, 1, 1, 1}}, &idx); e != nil {
		return 0, e
	}
	return idx, nil
}
func TUNInterface() (string, uint64, error) {
	idx, err := primaryAdapter()
	if err != nil {
		return "", 0, err
	}
	head, err := adapters()
	if err != nil {
		return "", 0, err
	}
	for a := head; a != nil; a = a.Next {
		if a.IfIndex != idx || a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK || a.Luid == 0 {
			continue
		}
		name := windows.UTF16PtrToString(a.FriendlyName)
		if name != "" && !strings.EqualFold(name, tunDevice) {
			return name, a.Luid, nil
		}
	}
	return "", 0, errors.New("no physical outbound interface available")
}
func tunServiceStatus() (svc.Status, error) {
	m, e := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if e != nil {
		return svc.Status{}, e
	}
	defer windows.CloseServiceHandle(m)
	h, e := windows.OpenService(m, wide(serviceName), windows.SERVICE_QUERY_STATUS)
	if e != nil {
		return svc.Status{}, e
	}
	defer windows.CloseServiceHandle(h)
	s := mgr.Service{Handle: h, Name: serviceName}
	return s.Query()
}
func trustedPipe(h windows.Handle) error {
	var pid uint32
	if e := windows.GetNamedPipeServerProcessId(h, &pid); e != nil {
		return e
	}
	st, e := tunServiceStatus()
	if e != nil {
		return e
	}
	if pid == 0 || pid != st.ProcessId {
		return errors.New("TUN pipe does not belong to the registered service")
	}
	return nil
}

type TUNSession struct {
	stop chan struct{}
	done chan struct{}
	once sync.Once
	err  error
}

func (s *TUNSession) Done() <-chan struct{} { return s.done }
func (s *TUNSession) Close() error          { s.once.Do(func() { close(s.stop) }); <-s.done; return s.err }

func CheckTUNService() error {
	st, e := tunServiceStatus()
	if e != nil {
		return winerr("query installed TUN service", e)
	}
	tunGrant.Lock()
	pid := tunGrant.servicePID
	tunGrant.Unlock()
	if st.State != svc.Running || pid == 0 || st.ProcessId != pid {
		return ErrTUNAuthorization
	}
	return nil
}

// StartTUN attaches to the service previously started by the user's explicit action.
func StartTUN(ctx context.Context, socksPort int, excludeIPs []string, dnsPort int, policy TUNPolicy) (*TUNSession, error) {
	req := tunRequest{Port: socksPort, DNSPort: dnsPort, Exclude: excludeIPs, Policy: policy}
	if _, e := req.config(); e != nil {
		return nil, e
	}
	sid, e := userSID()
	if e != nil {
		return nil, e
	}
	if e = CheckTUNService(); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	var h windows.Handle
	for {
		h, e = windows.CreateFile(pipeName(sid, uint32(os.Getpid())), windows.FILE_READ_DATA|windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, 0, nil, windows.OPEN_EXISTING, windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if e == nil {
			break
		}
		if !errors.Is(e, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(e, windows.ERROR_PIPE_BUSY) {
			return nil, winerr("connect TUN service", e)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("start TUN service from the app first: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	owned := true
	defer func() {
		if owned {
			windows.CloseHandle(h)
		}
	}()
	if e = trustedPipe(h); e != nil {
		return nil, e
	}
	b, _ := json.Marshal(req)
	if e = writePipe(h, append(b, '\n')); e != nil {
		return nil, e
	}
	line, e := readLine(ctx, h)
	if e != nil {
		return nil, e
	}
	if string(line) != "READY" {
		return nil, fmt.Errorf("start TUN: %s", line)
	}
	lease := &TUNSession{stop: make(chan struct{}), done: make(chan struct{})}
	owned = false
	go lease.monitor(h)
	return lease, nil
}
func (s *TUNSession) monitor(h windows.Handle) {
	defer close(s.done)
	defer windows.CloseHandle(h)
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-s.stop:
			if s.err = writePipe(h, []byte("STOP\n")); s.err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			var line []byte
			line, s.err = readLine(ctx, h)
			if s.err == nil && string(line) != "STOPPED" {
				s.err = errors.New("TUN service did not confirm cleanup")
			}
			return
		case <-tick.C:
			b, e := readPipe(h)
			if e != nil {
				s.err = e
				return
			}
			if len(b) > 0 {
				s.err = fmt.Errorf("TUN service exited: %s", b)
				return
			}
		}
	}
}
