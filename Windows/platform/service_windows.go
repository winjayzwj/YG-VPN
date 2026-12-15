package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

type tunService struct{}

func RunTUNService() error { return svc.Run(serviceName, tunService{}) }

func (tunService) Execute(args []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	if len(args) != 3 {
		return false, 87
	}
	sid, e := windows.StringToSid(args[1])
	if e != nil || sid.String() != args[1] {
		return false, 87
	}
	pid64, e := strconv.ParseUint(args[2], 10, 32)
	if e != nil || pid64 == 0 {
		return false, 87
	}
	pid := uint32(pid64)
	desktop, e := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if e != nil {
		return false, 5
	}
	defer windows.CloseHandle(desktop)
	var image [32768]uint16
	size := uint32(len(image))
	exe, e := os.Executable()
	if e != nil || windows.QueryFullProcessImageName(desktop, 0, &image[0], &size) != nil || !strings.EqualFold(exe, windows.UTF16ToString(image[:size])) {
		return false, 5
	}
	// The SCM start request is admin-authorized; only this SID can supply a SOCKS port.
	sd, e := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;0x100083;;;" + sid.String() + ")")
	if e != nil {
		return false, 5
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, e := windows.CreateNamedPipe(pipeName(sid.String(), pid), windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE, windows.PIPE_NOWAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, maxPipeMessage, maxPipeMessage, 0, &sa)
	if e != nil {
		return false, 5
	}
	defer windows.CloseHandle(h)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveTUN(ctx, h, pid, desktop) }()
	st := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	status <- st
	for {
		select {
		case e := <-done:
			if e != nil {
				return true, 1
			}
			return false, 0
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- st
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 10000}
				cancel()
				if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
					return true, 1
				}
				return false, 0
			}
		}
	}
}

func serveTUN(ctx context.Context, h windows.Handle, pid uint32, desktop windows.Handle) error {
	deadline := time.Now().Add(2 * time.Minute)
	for ctx.Err() == nil && time.Now().Before(deadline) {
		if state, e := windows.WaitForSingleObject(desktop, 0); e != nil || state != uint32(windows.WAIT_TIMEOUT) {
			return e
		}
		e := windows.ConnectNamedPipe(h, nil)
		if e == nil || errors.Is(e, windows.ERROR_PIPE_LISTENING) {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(80 * time.Millisecond):
			}
			continue
		}
		if !errors.Is(e, windows.ERROR_PIPE_CONNECTED) {
			return e
		}
		var peer uint32
		e = windows.GetNamedPipeClientProcessId(h, &peer)
		if e != nil {
			return e
		}
		if peer != pid {
			windows.DisconnectNamedPipe(h)
			continue
		}
		reload := false
		e = runSession(ctx, h, &reload)
		if !reload {
			return e
		}
		if e = windows.DisconnectNamedPipe(h); e != nil && !errors.Is(e, windows.ERROR_PIPE_NOT_CONNECTED) {
			return e
		}
		// Permit a settings-driven restart by the same still-living desktop only.
		deadline = time.Now().Add(60 * time.Second)
	}
	return nil
}

// A canceled handshake closes the pipe before its error reply. The next
// connection still goes through the original process-handle and PID checks.
func peerClosed(err error) bool {
	return errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED)
}

func runSession(ctx context.Context, h windows.Handle, reload *bool) (err error) {
	// Give the client time to read the terminal reply before closing the server end.
	defer func() {
		if err != nil {
			if sent := writePipe(h, []byte(strings.ReplaceAll(err.Error(), "\n", " ")+"\n")); sent != nil && !peerClosed(sent) {
				*reload = false
			}
		} else if *reload {
			err = writePipe(h, []byte("STOPPED\n"))
			if err != nil {
				*reload = false
			}
		}
		end := time.Now().Add(time.Second)
		for ctx.Err() == nil && time.Now().Before(end) {
			if _, e := readPipe(h); e != nil {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
	}()
	initial, cancel := context.WithTimeout(ctx, 5*time.Second)
	line, e := readLine(initial, h)
	cancel()
	if e != nil {
		return e
	}
	var req tunRequest
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&req); e != nil {
		return errors.New("invalid TUN request")
	}
	if e = dec.Decode(&struct{}{}); e != io.EOF {
		return errors.New("unexpected TUN request data")
	}
	data, e := req.config()
	if e != nil {
		return e
	}
	root, e := installRoot()
	if e != nil {
		return e
	}
	if e = verifyRegisteredService(root); e != nil {
		return e
	}
	dir := filepath.Join(root, "tun-runtime")
	if e = privateRunDir(dir); e != nil {
		return e
	}
	defer func() {
		if removeErr := os.RemoveAll(dir); removeErr != nil {
			*reload = false
			err = errors.Join(err, removeErr)
		}
	}()
	cfg := filepath.Join(dir, "config.json")
	if e = os.WriteFile(cfg, data, 0600); e != nil {
		return e
	}
	previous, err := readTUNLink()
	if err != nil {
		return err
	}
	if clear, err := tunReleased(previous.luid, previous); err != nil || !clear {
		return errors.Join(errors.New("existing TUN adapter or routes still active"), err)
	}
	child, e := launchTUNCore(filepath.Join(root, "assets", "mihomo.exe"), dir, cfg)
	if e != nil {
		return e
	}
	// STOPPED means process, routes and resolver cleanup all completed.
	var owner uint64
	defer func() {
		closeErr := child.close()
		downErr := waitTUNDown(owner)
		cleanup := errors.Join(closeErr, downErr, FlushDNSCache())
		// Only the same authenticated, living desktop may roll back to
		// another line, and only after successful cleanup.
		*reload = *reload && cleanup == nil && ctx.Err() == nil
		err = errors.Join(err, cleanup)
	}()
	*reload = true
	timeout := time.Now().Add(12 * time.Second)
	targets := req.routeSamples()
	for {
		link, lookupErr := readTUNLink()
		if lookupErr != nil {
			return lookupErr
		}
		// A driver can leave routes behind before OperStatusUp.
		if owner == 0 && link.luid != 0 {
			owner = link.luid
		}
		if link.ready(owner, targets, bestTUNRoute) && link.probe(ctx, bestTUNRoute, probeGateway) {
			break
		}
		if e = child.alive(); e != nil {
			return e
		}
		if _, e = readPipe(h); e != nil {
			return e
		}
		if time.Now().After(timeout) {
			return errors.New("TUN adapter, route or local DNS probe did not become ready")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(100 * time.Millisecond):
		}
	}
	if e = child.alive(); e != nil {
		return e
	}
	nextCheck := time.Now().Add(5 * time.Second)
	var failures tunnelFailures
	*reload = false
	if e = writePipe(h, []byte("READY\n")); e != nil {
		*reload = peerClosed(e)
		return e
	}
	poll := time.NewTicker(80 * time.Millisecond)
	defer poll.Stop()
	for {
		if e = child.alive(); e != nil {
			*reload = true
			return e
		}
		if time.Now().After(nextCheck) {
			link, lookupErr := readTUNLink()
			if failures.failed(lookupErr == nil && link.ready(owner, targets, bestTUNRoute) && link.probe(ctx, bestTUNRoute, probeGateway)) {
				*reload = true
				return errors.New("TUN interface, routes or local DNS probe no longer verified")
			}
			nextCheck = time.Now().Add(5 * time.Second)
		}
		b, e := readPipe(h)
		if e != nil {
			if peerClosed(e) {
				*reload = true
				return e
			}
			return e
		}
		if len(b) > 0 {
			if !bytes.Equal(b, []byte("STOP\n")) {
				return errors.New("invalid TUN command")
			}
			*reload = true
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-poll.C:
		}
	}
}
func trustedOwner(s *windows.SID) bool {
	return s != nil && (s.IsWellKnown(windows.WinLocalSystemSid) || s.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		s.String() == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
}

// Validate the protected parent first, then its children, so a lower-privilege
// process cannot swap a checked filename, junction or DLL directory under us.
func protectedPath(path string) error {
	attr, e := windows.GetFileAttributes(wide(path))
	if e != nil {
		return e
	}
	if attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("reparse point in service install: %s", path)
	}
	sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return e
	}
	const write = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES | 0x40 /* FILE_DELETE_CHILD */
	return protectedACL(sd, path, write)
}
func protectedACL(sd *windows.SECURITY_DESCRIPTOR, path string, write windows.ACCESS_MASK) error {
	write |= windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE
	owner, _, e := sd.Owner()
	if e != nil {
		return e
	}
	if !trustedOwner(owner) {
		return fmt.Errorf("untrusted owner of %s", path)
	}
	dacl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	if dacl == nil {
		return fmt.Errorf("unrestricted access to %s", path)
	}

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if e = windows.GetAce(dacl, i, &ace); e != nil {
			return e
		}
		if ace.Header.AceFlags&0x08 != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("unsupported ACL on %s", path)
		}
		if ace.Mask&write != 0 && !trustedOwner((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
			return fmt.Errorf("untrusted writer on %s", path)
		}
	}
	return nil
}
func installRoot() (string, error) {
	pf, e := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if e != nil {
		return "", e
	}
	root := filepath.Join(pf, "YG VPN")
	exe, e := os.Executable()
	if e != nil {
		return "", e
	}
	if !strings.EqualFold(filepath.Clean(exe), filepath.Join(root, "YG-VPN.exe")) {
		return "", errors.New("TUN requires the protected YG VPN installation")
	}
	assets := filepath.Join(root, "assets")
	for _, p := range []string{pf, root, exe, assets, filepath.Join(assets, "mihomo.exe"), filepath.Join(assets, "wintun.dll")} {
		if e = protectedPath(p); e != nil {
			return "", e
		}
	}
	// Windows loads dependency DLLs from the executable directory as well.
	for _, dir := range []string{root, assets} {
		entries, e := os.ReadDir(dir)
		if e != nil {
			return "", e
		}
		for _, entry := range entries {
			if strings.EqualFold(filepath.Ext(entry.Name()), ".dll") {
				if e = protectedPath(filepath.Join(dir, entry.Name())); e != nil {
					return "", e
				}
			}
		}
	}
	return root, nil
}
func privateRunDir(dir string) error {
	if _, e := os.Lstat(dir); e == nil {
		if e = protectedPath(dir); e != nil {
			return e
		}
		if e = os.RemoveAll(dir); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	sd, e := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if e != nil {
		return e
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	return windows.CreateDirectory(wide(dir), &sa)
}
