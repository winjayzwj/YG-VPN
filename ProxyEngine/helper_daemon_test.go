package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func createFakeAppBundle(t *testing.T, root string) (appExec, mihomoPath string) {
	t.Helper()
	macOSDir := filepath.Join(root, "YG VPN.app", "Contents", "MacOS")
	if err := os.MkdirAll(macOSDir, 0o755); err != nil {
		t.Fatalf("mkdir app bundle: %v", err)
	}
	appExec = filepath.Join(macOSDir, "YG VPN")
	if err := os.WriteFile(appExec, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write fake YG VPN: %v", err)
	}
	mihomoPath = filepath.Join(macOSDir, "yg-mihomo")
	// Mock yg-mihomo creates a real Unix socket at -ext-ctl-unix and exits cleanly on SIGTERM.
	mockMihomo := `#!/usr/bin/python3
import os, signal, socket, sys, time

args = sys.argv[1:]
ctl = None
i = 0
while i < len(args):
    if args[i] == "-ext-ctl-unix" and i + 1 < len(args):
        ctl = args[i + 1]
        i += 2
    else:
        i += 1
if not ctl:
    sys.stderr.write("missing -ext-ctl-unix\n")
    sys.exit(2)

running = True
def handle_term(signum, frame):
    global running
    running = False

signal.signal(signal.SIGTERM, handle_term)
signal.signal(signal.SIGINT, handle_term)

if os.path.exists(ctl):
    os.unlink(ctl)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(ctl)
srv.listen(4)
srv.settimeout(0.1)
try:
    while running:
        try:
            conn, _ = srv.accept()
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            conn.close()
        except socket.timeout:
            pass
finally:
    srv.close()
    try:
        os.unlink(ctl)
    except OSError:
        pass
`
	if err := os.WriteFile(mihomoPath, []byte(mockMihomo), 0o755); err != nil {
		t.Fatalf("write fake yg-mihomo: %v", err)
	}
	return appExec, mihomoPath
}

func createFakeAppSupport(t *testing.T, home string) (workDir, configPath, controlSocket string) {
	t.Helper()
	runtimeDir := filepath.Join(home, "Library", "Application Support", "YG VPN", "R")
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		t.Fatalf("mkdir runtime dir: %v", err)
	}
	workDir = runtimeDir
	configPath = filepath.Join(runtimeDir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("mode: rule\n"), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
	controlSocket = filepath.Join(runtimeDir, "c.sock")
	return workDir, configPath, controlSocket
}

func sendHelperRequest(t *testing.T, sockPath string, req helperRequest) helperResponse {
	t.Helper()
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial helper socket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	if _, err := conn.Write(append(raw, '\n')); err != nil {
		t.Fatalf("write request: %v", err)
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var resp helperResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("unmarshal response: %v (%q)", err, string(line))
	}
	return resp
}

func shortTempDir(t *testing.T, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func waitForSocket(t *testing.T, sockPath string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if fi, err := os.Lstat(sockPath); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for socket %s", sockPath)
}

func TestPeerCredentialsFromConnRealDarwin(t *testing.T) {
	dir := shortTempDir(t, "ygp-")
	sockPath := filepath.Join(dir, "peer.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	resCh := make(chan peerCredentials, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		creds, err := peerCredentialsFromConn(conn.(*net.UnixConn))
		if err != nil {
			errCh <- err
			return
		}
		resCh <- creds
	}()

	client, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer client.Close()

	select {
	case err := <-errCh:
		t.Fatalf("peerCredentialsFromConn failed: %v", err)
	case creds := <-resCh:
		if creds.PID != os.Getpid() {
			t.Fatalf("peer PID=%d, want %d", creds.PID, os.Getpid())
		}
		if creds.UID != uint32(os.Getuid()) {
			t.Fatalf("peer UID=%d, want %d", creds.UID, os.Getuid())
		}
		if creds.ExecPath == "" || !filepath.IsAbs(creds.ExecPath) {
			t.Fatalf("invalid ExecPath: %q", creds.ExecPath)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for peer credentials")
	}
}

func TestValidateCallerApp(t *testing.T) {
	// t.TempDir() lives under /var/folders/... (outside /tmp and /var/tmp).
	fakeHome := t.TempDir()
	appExec, _ := createFakeAppBundle(t, filepath.Join(fakeHome, "dev"))
	uid := uint32(os.Getuid())

	if err := validateCallerApp(peerCredentials{PID: os.Getpid(), UID: uid, ExecPath: appExec}, fakeHome); err != nil {
		t.Fatalf("expected valid dev app under caller home, got: %v", err)
	}

	// Reject arbitrary binary outside YG VPN.app.
	if err := validateCallerApp(peerCredentials{PID: os.Getpid(), UID: uid, ExecPath: "/bin/sh"}, fakeHome); err == nil {
		t.Fatal("expected /bin/sh to be rejected")
	}

	// Reject app placed under /tmp.
	tmpRoot := shortTempDir(t, "ygt-")
	tmpAppExec, _ := createFakeAppBundle(t, tmpRoot)
	if err := validateCallerApp(peerCredentials{PID: os.Getpid(), UID: uid, ExecPath: tmpAppExec}, tmpRoot); err == nil {
		t.Fatal("expected /tmp app to be rejected")
	}

	// Reject app outside caller home (and not in /Applications).
	otherHome := t.TempDir()
	otherExec, _ := createFakeAppBundle(t, otherHome)
	if err := validateCallerApp(peerCredentials{PID: os.Getpid(), UID: uid, ExecPath: otherExec}, fakeHome); err == nil {
		t.Fatal("expected app outside caller home to be rejected")
	}

	// Reject world-writable binary.
	wwRoot := t.TempDir()
	wwExec, _ := createFakeAppBundle(t, wwRoot)
	if err := os.Chmod(wwExec, 0o777); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := validateCallerApp(peerCredentials{PID: os.Getpid(), UID: uid, ExecPath: wwExec}, wwRoot); err == nil {
		t.Fatal("expected world-writable caller binary to be rejected")
	}

	// Reject symlink pretending to be YG VPN binary.
	symRoot := t.TempDir()
	symMacOS := filepath.Join(symRoot, "YG VPN.app", "Contents", "MacOS")
	_ = os.MkdirAll(symMacOS, 0o755)
	symExec := filepath.Join(symMacOS, "YG VPN")
	if err := os.Symlink("/bin/sh", symExec); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := validateCallerApp(peerCredentials{PID: os.Getpid(), UID: uid, ExecPath: symExec}, symRoot); err == nil {
		t.Fatal("expected symlinked caller binary to be rejected")
	}
}

func TestValidateStartPathsSecurity(t *testing.T) {
	fakeHome := shortTempDir(t, "ygs-")
	appExec, mihomoPath := createFakeAppBundle(t, fakeHome)
	workDir, configPath, controlSocket := createFakeAppSupport(t, fakeHome)
	uid := uint32(os.Getuid())
	creds := peerCredentials{PID: os.Getpid(), UID: uid, GID: uint32(os.Getgid()), ExecPath: appExec}

	goodReq := helperRequest{
		Action:        "start",
		MihomoPath:    mihomoPath,
		WorkDir:       workDir,
		ConfigPath:    configPath,
		ControlSocket: controlSocket,
		OwnerPid:      creds.PID,
	}
	if _, err := validateStartPaths(goodReq, creds, fakeHome); err != nil {
		t.Fatalf("expected valid start paths, got error: %v", err)
	}

	// Prepare adversarial fixtures.
	outsideDir := shortTempDir(t, "ygo-")
	outsideFile := filepath.Join(outsideDir, "evil.yaml")
	_ = os.WriteFile(outsideFile, []byte("evil"), 0o600)

	symWork := filepath.Join(workDir, "sym-work")
	_ = os.Symlink(outsideDir, symWork)

	symCfg := filepath.Join(workDir, "sym-config.yaml")
	_ = os.Symlink(outsideFile, symCfg)

	symSock := filepath.Join(workDir, "sym.sock")
	_ = os.Symlink(outsideFile, symSock)

	regSock := filepath.Join(workDir, "regular.sock")
	_ = os.WriteFile(regSock, []byte("not a socket"), 0o600)

	otherAppRoot := shortTempDir(t, "yga-")
	_, otherMihomo := createFakeAppBundle(t, otherAppRoot)

	// World-writable yg-mihomo copy in a separate bundle.
	wwRoot := shortTempDir(t, "ygw-")
	wwAppExec, wwMihomo := createFakeAppBundle(t, wwRoot)
	_ = os.Chmod(wwMihomo, 0o777)

	// Symlinked yg-mihomo in a separate bundle.
	symAppRoot := shortTempDir(t, "ygm-")
	symAppExec, symMihomo := createFakeAppBundle(t, symAppRoot)
	_ = os.Remove(symMihomo)
	_ = os.Symlink("/bin/sh", symMihomo)

	badCases := []struct {
		name  string
		creds peerCredentials
		mut   func(*helperRequest)
	}{
		{
			name:  "mismatched ownerPid",
			creds: creds,
			mut:   func(r *helperRequest) { r.OwnerPid = creds.PID + 1 },
		},
		{
			name:  "wrong mihomo basename",
			creds: creds,
			mut:   func(r *helperRequest) { r.MihomoPath = appExec },
		},
		{
			name:  "mihomo from different app bundle",
			creds: creds,
			mut:   func(r *helperRequest) { r.MihomoPath = otherMihomo },
		},
		{
			name:  "world-writable mihomo",
			creds: peerCredentials{PID: creds.PID, UID: uid, ExecPath: wwAppExec},
			mut:   func(r *helperRequest) { r.MihomoPath = wwMihomo },
		},
		{
			name:  "symlinked mihomo escape",
			creds: peerCredentials{PID: creds.PID, UID: uid, ExecPath: symAppExec},
			mut:   func(r *helperRequest) { r.MihomoPath = symMihomo },
		},
		{
			name:  "workDir traversal",
			creds: creds,
			mut:   func(r *helperRequest) { r.WorkDir = filepath.Join(workDir, "..", "..", "..") },
		},
		{
			name:  "workDir symlink escape",
			creds: creds,
			mut:   func(r *helperRequest) { r.WorkDir = symWork },
		},
		{
			name:  "configPath outside app support",
			creds: creds,
			mut:   func(r *helperRequest) { r.ConfigPath = outsideFile },
		},
		{
			name:  "configPath symlink escape",
			creds: creds,
			mut:   func(r *helperRequest) { r.ConfigPath = symCfg },
		},
		{
			name:  "controlSocket outside app support",
			creds: creds,
			mut:   func(r *helperRequest) { r.ControlSocket = filepath.Join(outsideDir, "x.sock") },
		},
		{
			name:  "controlSocket existing symlink",
			creds: creds,
			mut:   func(r *helperRequest) { r.ControlSocket = symSock },
		},
		{
			name:  "controlSocket existing regular file",
			creds: creds,
			mut:   func(r *helperRequest) { r.ControlSocket = regSock },
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			req := goodReq
			tc.mut(&req)
			if _, err := validateStartPaths(req, tc.creds, fakeHome); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestHelperDaemonProtocolAndLifecycle(t *testing.T) {
	fakeHome := shortTempDir(t, "ygh-")
	appExec, mihomoPath := createFakeAppBundle(t, fakeHome)
	workDir, configPath, controlSocket := createFakeAppSupport(t, fakeHome)
	configPath2 := filepath.Join(workDir, "config2.yaml")
	if err := os.WriteFile(configPath2, []byte("mode: global\n"), 0o600); err != nil {
		t.Fatalf("write config2: %v", err)
	}

	sockPath := filepath.Join(fakeHome, "helper.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	uid := uint32(os.Getuid())
	gid := uint32(os.Getgid())
	srv := newHelperServer(ctx, helperOptions{
		SocketPath: sockPath,
		PeerCreds: func(_ *net.UnixConn) (peerCredentials, error) {
			return peerCredentials{PID: os.Getpid(), UID: uid, GID: gid, ExecPath: appExec}, nil
		},
		LookupHomeDir: func(_ uint32) (string, error) { return fakeHome, nil },
		ValidateCaller: func(_ peerCredentials, _ string) error {
			return nil
		},
		ProcessAlive:        processAlive,
		WatchdogInterval:    50 * time.Millisecond,
		StopTimeout:         2 * time.Second,
		ControlReadyTimeout: 4 * time.Second,
		SkipChown:           true,
	})

	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.serve(ctx) }()
	waitForSocket(t, sockPath)

	// 1. ping when idle.
	pingResp := sendHelperRequest(t, sockPath, helperRequest{Action: "ping"})
	if !pingResp.OK || pingResp.Version != "3" || pingResp.Running || pingResp.PID != 0 {
		t.Fatalf("unexpected idle ping: %+v", pingResp)
	}

	// 2. status when idle.
	statusResp := sendHelperRequest(t, sockPath, helperRequest{Action: "status"})
	if !statusResp.OK || statusResp.Running || statusResp.PID != 0 {
		t.Fatalf("unexpected idle status: %+v", statusResp)
	}

	// 3. start mock yg-mihomo.
	startResp := sendHelperRequest(t, sockPath, helperRequest{
		Action:        "start",
		MihomoPath:    mihomoPath,
		WorkDir:       workDir,
		ConfigPath:    configPath,
		ControlSocket: controlSocket,
		OwnerPid:      os.Getpid(),
	})
	if !startResp.OK || !startResp.Running || startResp.PID <= 0 {
		t.Fatalf("start failed: %+v", startResp)
	}
	firstPID := startResp.PID

	// Verify control socket exists, has mode 0600, and answers connections.
	fi, err := os.Lstat(controlSocket)
	if err != nil {
		t.Fatalf("stat controlSocket: %v", err)
	}
	if fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("controlSocket mode=%v, want socket 0600", fi.Mode())
	}
	cConn, err := net.DialTimeout("unix", controlSocket, time.Second)
	if err != nil {
		t.Fatalf("dial controlSocket: %v", err)
	}
	cConn.Close()

	// 4. status reports running instance.
	statusResp = sendHelperRequest(t, sockPath, helperRequest{Action: "status"})
	if !statusResp.OK || !statusResp.Running || statusResp.PID != firstPID ||
		statusResp.OwnerPid != os.Getpid() || !strings.HasSuffix(statusResp.ConfigPath, "config.yaml") {
		t.Fatalf("unexpected running status: %+v", statusResp)
	}

	// 5. starting again gracefully stops the old process and spawns a new one.
	startResp2 := sendHelperRequest(t, sockPath, helperRequest{
		Action:        "start",
		MihomoPath:    mihomoPath,
		WorkDir:       workDir,
		ConfigPath:    configPath2,
		ControlSocket: controlSocket,
		OwnerPid:      os.Getpid(),
	})
	if !startResp2.OK || !startResp2.Running || startResp2.PID <= 0 || startResp2.PID == firstPID {
		t.Fatalf("restart failed: %+v (firstPID=%d)", startResp2, firstPID)
	}
	if processAlive(firstPID) {
		t.Fatalf("old yg-mihomo PID %d still alive after replacement", firstPID)
	}
	secondPID := startResp2.PID

	// 6. stop gracefully terminates second process and cleans up socket.
	stopResp := sendHelperRequest(t, sockPath, helperRequest{Action: "stop"})
	if !stopResp.OK || stopResp.Running || stopResp.PID != 0 {
		t.Fatalf("stop failed: %+v", stopResp)
	}
	if processAlive(secondPID) {
		t.Fatalf("yg-mihomo PID %d still alive after stop", secondPID)
	}
	if _, err := os.Lstat(controlSocket); !os.IsNotExist(err) {
		t.Fatalf("expected controlSocket to be removed after stop, err=%v", err)
	}

	cancel()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("serve returned error on cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for helperServer shutdown")
	}
}

func TestHelperDaemonOwnerWatchdogAutoStop(t *testing.T) {
	fakeHome := shortTempDir(t, "ygw-")
	appExec, mihomoPath := createFakeAppBundle(t, fakeHome)
	workDir, configPath, controlSocket := createFakeAppSupport(t, fakeHome)

	// Spawn a real dummy owner process so watchdog uses real kill(ownerPid, 0) -> ESRCH.
	ownerCmd := exec.Command("/bin/sleep", "30")
	if err := ownerCmd.Start(); err != nil {
		t.Fatalf("start dummy owner: %v", err)
	}
	ownerPID := ownerCmd.Process.Pid
	t.Cleanup(func() {
		if ownerCmd.Process != nil {
			_ = ownerCmd.Process.Kill()
			_ = ownerCmd.Wait()
		}
	})

	sockPath := filepath.Join(fakeHome, "helper.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	uid := uint32(os.Getuid())
	gid := uint32(os.Getgid())
	srv := newHelperServer(ctx, helperOptions{
		SocketPath: sockPath,
		PeerCreds: func(_ *net.UnixConn) (peerCredentials, error) {
			return peerCredentials{PID: ownerPID, UID: uid, GID: gid, ExecPath: appExec}, nil
		},
		LookupHomeDir:       func(_ uint32) (string, error) { return fakeHome, nil },
		ValidateCaller:      func(_ peerCredentials, _ string) error { return nil },
		ProcessAlive:        processAlive,
		WatchdogInterval:    40 * time.Millisecond,
		StopTimeout:         2 * time.Second,
		ControlReadyTimeout: 4 * time.Second,
		SkipChown:           true,
	})

	go func() { _ = srv.serve(ctx) }()
	waitForSocket(t, sockPath)

	startResp := sendHelperRequest(t, sockPath, helperRequest{
		Action:        "start",
		MihomoPath:    mihomoPath,
		WorkDir:       workDir,
		ConfigPath:    configPath,
		ControlSocket: controlSocket,
		OwnerPid:      ownerPID,
	})
	if !startResp.OK || !startResp.Running || startResp.PID <= 0 {
		t.Fatalf("start failed: %+v", startResp)
	}
	mihomoPID := startResp.PID

	// Kill and reap the owner process so kill(ownerPID, 0) returns ESRCH immediately.
	if err := ownerCmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("kill owner: %v", err)
	}
	_ = ownerCmd.Wait()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := sendHelperRequest(t, sockPath, helperRequest{Action: "status"})
		if st.OK && !st.Running && !processAlive(mihomoPID) {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("watchdog did not stop yg-mihomo (pid=%s) after owner exit", strconv.Itoa(mihomoPID))
}

func TestHelperDaemonRejectsUnauthorizedCaller(t *testing.T) {
	dir := shortTempDir(t, "ygu-")
	sockPath := filepath.Join(dir, "helper.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Use real PeerCreds + real ValidateCaller: the go test binary is NOT YG VPN.app.
	srv := newHelperServer(ctx, helperOptions{
		SocketPath: sockPath,
	})
	go func() { _ = srv.serve(ctx) }()
	waitForSocket(t, sockPath)

	resp := sendHelperRequest(t, sockPath, helperRequest{Action: "ping"})
	if resp.OK || !strings.Contains(resp.Error, "unauthorized caller") {
		t.Fatalf("expected unauthorized caller rejection, got: %+v", resp)
	}
}

type fakeNetworkSetup struct {
	mu       sync.Mutex
	order    []string
	services map[string]*macServiceProxyState
	calls    int
}

func newFakeNetworkSetup(initial map[string]macServiceProxyState, order []string) *fakeNetworkSetup {
	svcs := make(map[string]*macServiceProxyState, len(initial))
	for k, v := range initial {
		cp := v
		if len(v.BypassDomains) > 0 {
			cp.BypassDomains = append([]string(nil), v.BypassDomains...)
		}
		svcs[k] = &cp
	}
	return &fakeNetworkSetup{order: order, services: svcs}
}

func (f *fakeNetworkSetup) state(svc string) macServiceProxyState {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *f.services[svc]
	if len(cp.BypassDomains) > 0 {
		cp.BypassDomains = append([]string(nil), cp.BypassDomains...)
	}
	return cp
}

func (f *fakeNetworkSetup) run(args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if len(args) == 0 {
		return nil, fmt.Errorf("empty networksetup args")
	}
	switch args[0] {
	case "-listallnetworkservices":
		lines := append([]string{"An asterisk (*) denotes that a network service is disabled."}, f.order...)
		return []byte(strings.Join(lines, "\n") + "\n"), nil
	case "-getwebproxy":
		return formatProxyEndpoint(f.services[args[1]].Web), nil
	case "-getsecurewebproxy":
		return formatProxyEndpoint(f.services[args[1]].SecureWeb), nil
	case "-getsocksfirewallproxy":
		return formatProxyEndpoint(f.services[args[1]].SOCKS), nil
	case "-getautoproxyurl":
		st := f.services[args[1]]
		urlVal := st.AutoProxyURL
		if urlVal == "" {
			urlVal = "(null)"
		}
		en := "No"
		if st.AutoProxyEnabled {
			en = "Yes"
		}
		return []byte(fmt.Sprintf("URL: %s\nEnabled: %s\n", urlVal, en)), nil
	case "-getproxyautodiscovery":
		v := "Off"
		if f.services[args[1]].AutoDiscoveryOn {
			v = "On"
		}
		return []byte("Auto Proxy Discovery: " + v + "\n"), nil
	case "-getproxybypassdomains":
		doms := f.services[args[1]].BypassDomains
		if len(doms) == 0 {
			return []byte(fmt.Sprintf("There aren't any Bypass Domains set on %s.\n", args[1])), nil
		}
		return []byte(strings.Join(doms, "\n") + "\n"), nil
	case "-setwebproxy":
		p, _ := strconv.Atoi(args[3])
		f.services[args[1]].Web.Server = args[2]
		f.services[args[1]].Web.Port = p
		return nil, nil
	case "-setwebproxystate":
		f.services[args[1]].Web.Enabled = strings.EqualFold(args[2], "on")
		return nil, nil
	case "-setsecurewebproxy":
		p, _ := strconv.Atoi(args[3])
		f.services[args[1]].SecureWeb.Server = args[2]
		f.services[args[1]].SecureWeb.Port = p
		return nil, nil
	case "-setsecurewebproxystate":
		f.services[args[1]].SecureWeb.Enabled = strings.EqualFold(args[2], "on")
		return nil, nil
	case "-setsocksfirewallproxy":
		p, _ := strconv.Atoi(args[3])
		f.services[args[1]].SOCKS.Server = args[2]
		f.services[args[1]].SOCKS.Port = p
		return nil, nil
	case "-setsocksfirewallproxystate":
		f.services[args[1]].SOCKS.Enabled = strings.EqualFold(args[2], "on")
		return nil, nil
	case "-setautoproxyurl":
		f.services[args[1]].AutoProxyURL = args[2]
		return nil, nil
	case "-setautoproxystate":
		f.services[args[1]].AutoProxyEnabled = strings.EqualFold(args[2], "on")
		return nil, nil
	case "-setproxyautodiscovery":
		f.services[args[1]].AutoDiscoveryOn = strings.EqualFold(args[2], "on")
		return nil, nil
	case "-setproxybypassdomains":
		if len(args) == 3 && args[2] == "Empty" {
			f.services[args[1]].BypassDomains = nil
		} else {
			f.services[args[1]].BypassDomains = append([]string(nil), args[2:]...)
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("unexpected networksetup command: %v", args)
	}
}

func formatProxyEndpoint(ep macProxyEndpoint) []byte {
	en := "No"
	if ep.Enabled {
		en = "Yes"
	}
	return []byte(fmt.Sprintf("Enabled: %s\nServer: %s\nPort: %d\nAuthenticated Proxy Enabled: 0\n", en, ep.Server, ep.Port))
}

func TestHelperSystemProxyPreservesAndRestoresClash(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	clashInitial := macServiceProxyState{
		Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		BypassDomains: []string{"127.0.0.1", "localhost", "*.crashlytics.com", "<local>"},
	}
	wifiOffInitial := macServiceProxyState{
		AutoProxyEnabled: true,
		AutoProxyURL:     "http://127.0.0.1:7890/pac",
		AutoDiscoveryOn:  true,
	}

	fake := newFakeNetworkSetup(map[string]macServiceProxyState{
		"Ethernet": clashInitial,
		"Wi-Fi":    wifiOffInitial,
	}, []string{"Ethernet", "Wi-Fi", "*Disabled USB"})

	var dnsFlushes atomic.Int32
	srv := newHelperServer(ctx, helperOptions{
		RunNetworkSetup:   fake.run,
		ProcessAlive:      func(int) bool { return true },
		WatchdogInterval:  20 * time.Millisecond,
		LoopbackPortAlive: func(port int) bool { return port == 7890 },
		FlushDNSCache:     func() { dnsFlushes.Add(1) },
	})
	creds := peerCredentials{PID: 12345, ExecPath: "/Applications/YG VPN.app/Contents/MacOS/YG VPN"}

	// 1. Clearing before any YG takeover must be a complete no-op (never wipes Clash).
	if err := srv.clearSystemProxy(); err != nil {
		t.Fatalf("empty clearSystemProxy failed: %v", err)
	}
	if fake.calls != 0 {
		t.Fatalf("expected 0 networksetup calls on empty clear, got %d", fake.calls)
	}
	if dnsFlushes.Load() != 0 {
		t.Fatalf("expected 0 DNS flushes on empty clear, got %d", dnsFlushes.Load())
	}

	// 2. YG takes over 7894, then changes port to 7895 while still connected.
	if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
		t.Fatalf("setSystemProxy 7894 failed: %v", err)
	}
	if got := fake.state("Ethernet").Web; got != (macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7894}) {
		t.Fatalf("expected Ethernet web 7894, got %+v", got)
	}
	if err := srv.setSystemProxy(7895, 7895, creds); err != nil {
		t.Fatalf("setSystemProxy 7895 failed: %v", err)
	}

	// 3. YG disconnects -> Ethernet must restore back to Clash 7890 + original bypass, Wi-Fi back to PAC + off.
	if err := srv.clearSystemProxy(); err != nil {
		t.Fatalf("clearSystemProxy failed: %v", err)
	}
	if got := fake.state("Ethernet"); !reflect.DeepEqual(got, clashInitial) {
		t.Fatalf("Ethernet not restored to Clash state:\n got=%+v\nwant=%+v", got, clashInitial)
	}
	gotWifi := fake.state("Wi-Fi")
	if gotWifi.Web.Enabled || gotWifi.SecureWeb.Enabled || gotWifi.SOCKS.Enabled ||
		gotWifi.AutoProxyEnabled != wifiOffInitial.AutoProxyEnabled ||
		gotWifi.AutoProxyURL != wifiOffInitial.AutoProxyURL ||
		gotWifi.AutoDiscoveryOn != wifiOffInitial.AutoDiscoveryOn ||
		len(gotWifi.BypassDomains) != 0 {
		t.Fatalf("Wi-Fi not restored to original PAC/off state:\n got=%+v\nwant=%+v", gotWifi, wifiOffInitial)
	}

	// 4. External takeover guard: Clash reclaims 7890 while YG is running -> YG disconnect must NOT touch 7890.
	if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
		t.Fatalf("setSystemProxy second round failed: %v", err)
	}
	fake.mu.Lock()
	fake.services["Ethernet"].Web = macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890}
	fake.services["Ethernet"].SecureWeb = macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890}
	fake.services["Ethernet"].SOCKS = macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890}
	fake.services["Ethernet"].BypassDomains = []string{"custom.clash.local"}
	fake.mu.Unlock()

	if err := srv.clearSystemProxy(); err != nil {
		t.Fatalf("clearSystemProxy after Clash takeover failed: %v", err)
	}
	gotEth := fake.state("Ethernet")
	if gotEth.Web.Port != 7890 || !gotEth.Web.Enabled || !reflect.DeepEqual(gotEth.BypassDomains, []string{"custom.clash.local"}) {
		t.Fatalf("clearSystemProxy clobbered Clash's reclaimed proxy: %+v", gotEth)
	}
}

func TestHelperSystemProxyRestoresDisabledClashEndpoints(t *testing.T) {
	// Clash TUN can leave its mixed port configured on every scheme with all switches off.
	clash := macProxyEndpoint{Server: "127.0.0.1", Port: 7890}
	initial := macServiceProxyState{Web: clash, SecureWeb: clash, SOCKS: clash}
	fake := newFakeNetworkSetup(map[string]macServiceProxyState{"Ethernet": initial}, []string{"Ethernet"})
	srv := newHelperServer(context.Background(), helperOptions{RunNetworkSetup: fake.run})
	if err := srv.setSystemProxy(7897, 7897, peerCredentials{}); err != nil {
		t.Fatal(err)
	}
	if err := srv.clearSystemProxy(); err != nil {
		t.Fatal(err)
	}
	if got := fake.state("Ethernet"); !reflect.DeepEqual(got, initial) {
		t.Fatalf("saved endpoints after disconnect: got %+v, want %+v", got, initial)
	}
}

func TestHelperSystemProxyRejectsIncompleteTakeoverSnapshot(t *testing.T) {
	clash := macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890}
	initial := macServiceProxyState{Web: clash, SecureWeb: clash, SOCKS: clash}
	order := []string{"Ethernet", "Wi-Fi"}
	fake := newFakeNetworkSetup(map[string]macServiceProxyState{"Ethernet": initial, "Wi-Fi": initial}, order)
	readErr := errors.New("could not read HTTPS proxy")
	var writes atomic.Int32
	srv := newHelperServer(context.Background(), helperOptions{
		LoopbackPortAlive: func(port int) bool { return port == 7890 },
		RunNetworkSetup: func(args ...string) ([]byte, error) {
			if args[0] == "-getsecurewebproxy" && args[1] == "Wi-Fi" {
				return nil, readErr
			}
			if strings.HasPrefix(args[0], "-set") {
				writes.Add(1)
			}
			return fake.run(args...)
		},
	})
	err := srv.setSystemProxy(7897, 7897, peerCredentials{})
	if !errors.Is(err, readErr) || writes.Load() != 0 || len(srv.proxySnapshots) != 0 {
		t.Fatalf("incomplete takeover: err=%v writes=%d snapshots=%d", err, writes.Load(), len(srv.proxySnapshots))
	}
}

func TestHelperSystemProxyOwnerWatchdogRestoresClashOnCrash(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	clashInitial := macServiceProxyState{
		Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		BypassDomains: []string{"127.0.0.1", "localhost"},
	}
	fake := newFakeNetworkSetup(map[string]macServiceProxyState{
		"Ethernet": clashInitial,
	}, []string{"Ethernet"})

	var alive atomic.Bool
	alive.Store(true)
	var dnsFlushes atomic.Int32
	snapPath := filepath.Join(t.TempDir(), "proxy-snap.json")
	srv := newHelperServer(ctx, helperOptions{
		ProxySnapshotPath: snapPath,
		RunNetworkSetup:   fake.run,
		ProcessAlive:      func(int) bool { return alive.Load() },
		ProcessExecPath:   func(int) (string, error) { return "/Applications/YG VPN.app/Contents/MacOS/YG VPN", nil },
		WatchdogInterval:  20 * time.Millisecond,
		LoopbackPortAlive: func(port int) bool { return port == 7890 },
		FlushDNSCache:     func() { dnsFlushes.Add(1) },
	})
	creds := peerCredentials{PID: 54321, ExecPath: "/Applications/YG VPN.app/Contents/MacOS/YG VPN"}

	if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
		t.Fatalf("setSystemProxy failed: %v", err)
	}
	if fake.state("Ethernet").Web.Port != 7894 {
		t.Fatalf("expected YG 7894 active before crash")
	}

	// Simulate abrupt kill -9 of YG VPN in non-TUN mode.
	alive.Store(false)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if reflect.DeepEqual(fake.state("Ethernet"), clashInitial) && dnsFlushes.Load() > 0 {
			if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
				t.Fatalf("expected snapshot file removed after watchdog cleanup, err=%v", err)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("proxy owner watchdog did not restore Clash 7890 & flush DNS after crash; state=%+v flushes=%d", fake.state("Ethernet"), dnsFlushes.Load())
}

func TestHelperSystemProxySnapshotPersistenceAcrossRestart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	clashInitial := macServiceProxyState{
		Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		BypassDomains: []string{"127.0.0.1", "localhost", "<local>"},
	}
	fake := newFakeNetworkSetup(map[string]macServiceProxyState{
		"Wi-Fi": clashInitial,
	}, []string{"Wi-Fi"})

	snapPath := filepath.Join(t.TempDir(), "helper-proxy.json")
	creds := peerCredentials{PID: 4242, ExecPath: "/Applications/YG VPN.app/Contents/MacOS/YG VPN"}

	srv1 := newHelperServer(ctx, helperOptions{
		ProxySnapshotPath: snapPath,
		RunNetworkSetup:   fake.run,
		ProcessAlive:      func(int) bool { return true },
		WatchdogInterval:  50 * time.Millisecond,
		LoopbackPortAlive: func(port int) bool { return port == 7890 },
	})
	if err := srv1.setSystemProxy(7894, 7894, creds); err != nil {
		t.Fatalf("srv1 setSystemProxy failed: %v", err)
	}

	fi, err := os.Lstat(snapPath)
	if err != nil {
		t.Fatalf("expected snapshot file to exist: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot permissions = %o, want 0600", fi.Mode().Perm())
	}

	// Simulate helper daemon restart: new helperServer loads snapshot automatically.
	var dnsFlushes atomic.Int32
	srv2 := newHelperServer(ctx, helperOptions{
		ProxySnapshotPath: snapPath,
		RunNetworkSetup:   fake.run,
		ProcessAlive:      func(int) bool { return true },
		WatchdogInterval:  50 * time.Millisecond,
		LoopbackPortAlive: func(port int) bool { return port == 7890 },
		FlushDNSCache:     func() { dnsFlushes.Add(1) },
	})
	if len(srv2.proxySnapshots) != 1 {
		t.Fatalf("expected srv2 to load 1 persisted proxy snapshot, got %d", len(srv2.proxySnapshots))
	}
	if srv2.proxyOwnerPid != creds.PID || srv2.proxyOwnerExecPath != creds.ExecPath {
		t.Fatalf("expected srv2 to load owner (%d, %q), got (%d, %q)",
			creds.PID, creds.ExecPath, srv2.proxyOwnerPid, srv2.proxyOwnerExecPath)
	}

	// Updating YG ports after restart must still preserve original Clash 7890.
	if err := srv2.setSystemProxy(7895, 7895, creds); err != nil {
		t.Fatalf("srv2 setSystemProxy 7895 failed: %v", err)
	}
	if err := srv2.clearSystemProxy(); err != nil {
		t.Fatalf("srv2 clearSystemProxy failed: %v", err)
	}
	if got := fake.state("Wi-Fi"); !reflect.DeepEqual(got, clashInitial) {
		t.Fatalf("Wi-Fi not restored to Clash 7890 after restart:\n got=%+v\nwant=%+v", got, clashInitial)
	}
	if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
		t.Fatalf("expected snapshot file to be removed after clear, err=%v", err)
	}
	if dnsFlushes.Load() != 1 {
		t.Fatalf("expected 1 DNS flush on clearSystemProxy, got %d", dnsFlushes.Load())
	}

	// Corrupt snapshot files must be safely ignored on startup.
	corruptPath := filepath.Join(t.TempDir(), "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt snapshot: %v", err)
	}
	srvCorrupt := newHelperServer(ctx, helperOptions{
		ProxySnapshotPath: corruptPath,
		RunNetworkSetup:   fake.run,
	})
	if len(srvCorrupt.proxySnapshots) != 0 {
		t.Fatalf("expected corrupt snapshot ignored, got %+v", srvCorrupt.proxySnapshots)
	}
}

func TestHelperSystemProxyDeadLoopbackForcedOff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	creds := peerCredentials{PID: 31337, ExecPath: "/Applications/YG VPN.app/Contents/MacOS/YG VPN"}

	t.Run("alive_original_7890_restored_on", func(t *testing.T) {
		clashInitial := macServiceProxyState{
			Web:       macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
			SecureWeb: macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
			SOCKS:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		}
		fake := newFakeNetworkSetup(map[string]macServiceProxyState{"Ethernet": clashInitial}, []string{"Ethernet"})
		srv := newHelperServer(ctx, helperOptions{
			RunNetworkSetup:   fake.run,
			ProcessAlive:      func(int) bool { return true },
			LoopbackPortAlive: func(port int) bool { return port == 7890 },
		})
		if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
			t.Fatalf("setSystemProxy failed: %v", err)
		}
		if err := srv.clearSystemProxy(); err != nil {
			t.Fatalf("clearSystemProxy failed: %v", err)
		}
		if got := fake.state("Ethernet"); !reflect.DeepEqual(got, clashInitial) {
			t.Fatalf("expected live 7890 restored on:\n got=%+v\nwant=%+v", got, clashInitial)
		}
	})

	t.Run("dead_original_7890_forced_off", func(t *testing.T) {
		clashInitial := macServiceProxyState{
			Web:       macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
			SecureWeb: macProxyEndpoint{Enabled: true, Server: "localhost", Port: 7890},
			SOCKS:     macProxyEndpoint{Enabled: true, Server: "::1", Port: 7890},
		}
		fake := newFakeNetworkSetup(map[string]macServiceProxyState{"Ethernet": clashInitial}, []string{"Ethernet"})
		var clashAlive atomic.Bool
		clashAlive.Store(true)
		var dnsFlushes atomic.Int32
		srv := newHelperServer(ctx, helperOptions{
			RunNetworkSetup:   fake.run,
			ProcessAlive:      func(int) bool { return true },
			LoopbackPortAlive: func(port int) bool { return port == 7890 && clashAlive.Load() },
			FlushDNSCache:     func() { dnsFlushes.Add(1) },
		})
		if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
			t.Fatalf("setSystemProxy failed: %v", err)
		}
		// Clash exits while YG VPN is running.
		clashAlive.Store(false)

		if err := srv.clearSystemProxy(); err != nil {
			t.Fatalf("clearSystemProxy failed: %v", err)
		}
		got := fake.state("Ethernet")
		if got.Web.Enabled || got.SecureWeb.Enabled || got.SOCKS.Enabled {
			t.Fatalf("dead loopback proxy must be forced off, got %+v", got)
		}
		if dnsFlushes.Load() != 1 {
			t.Fatalf("expected 1 DNS flush, got %d", dnsFlushes.Load())
		}
	})

	t.Run("stale_dead_loopback_sanitized_on_takeover", func(t *testing.T) {
		staleDead := macServiceProxyState{
			Web:       macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7899},
			SecureWeb: macProxyEndpoint{Enabled: true, Server: "localhost", Port: 7899},
			SOCKS:     macProxyEndpoint{Enabled: true, Server: "::1", Port: 7899},
		}
		fake := newFakeNetworkSetup(map[string]macServiceProxyState{"Wi-Fi": staleDead}, []string{"Wi-Fi"})
		var port7899Alive atomic.Bool
		port7899Alive.Store(false)
		srv := newHelperServer(ctx, helperOptions{
			RunNetworkSetup:   fake.run,
			ProcessAlive:      func(int) bool { return true },
			LoopbackPortAlive: func(port int) bool { return port == 7899 && port7899Alive.Load() },
		})
		if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
			t.Fatalf("setSystemProxy failed: %v", err)
		}
		saved := srv.proxySnapshots["Wi-Fi"].Original
		if saved.Web != (macProxyEndpoint{}) || saved.SecureWeb != (macProxyEndpoint{}) || saved.SOCKS != (macProxyEndpoint{}) {
			t.Fatalf("expected stale dead loopback sanitized in snapshot, got %+v", saved)
		}
		// Even if something later binds 7899, sanitized original remains off.
		port7899Alive.Store(true)
		if err := srv.clearSystemProxy(); err != nil {
			t.Fatalf("clearSystemProxy failed: %v", err)
		}
		got := fake.state("Wi-Fi")
		if got.Web.Enabled || got.SecureWeb.Enabled || got.SOCKS.Enabled {
			t.Fatalf("expected sanitized dead loopback to stay off, got %+v", got)
		}
	})

	t.Run("real_loopback_probe_live_then_closed", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen loopback: %v", err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		defer ln.Close()

		initial := macServiceProxyState{
			Web:       macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: port},
			SecureWeb: macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: port},
			SOCKS:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: port},
		}
		fake := newFakeNetworkSetup(map[string]macServiceProxyState{"Ethernet": initial}, []string{"Ethernet"})
		// Omit LoopbackPortAlive to exercise defaultLoopbackPortAlive against real socket.
		srv := newHelperServer(ctx, helperOptions{
			RunNetworkSetup: fake.run,
			ProcessAlive:    func(int) bool { return true },
		})

		if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
			t.Fatalf("setSystemProxy (live) failed: %v", err)
		}
		if err := srv.clearSystemProxy(); err != nil {
			t.Fatalf("clearSystemProxy (live) failed: %v", err)
		}
		if got := fake.state("Ethernet"); !reflect.DeepEqual(got, initial) {
			t.Fatalf("expected real live loopback restored, got %+v", got)
		}

		// Re-takeover, close listener, then clear -> must force off.
		if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
			t.Fatalf("setSystemProxy (before close) failed: %v", err)
		}
		_ = ln.Close()
		if err := srv.clearSystemProxy(); err != nil {
			t.Fatalf("clearSystemProxy (after close) failed: %v", err)
		}
		got := fake.state("Ethernet")
		if got.Web.Enabled || got.SecureWeb.Enabled || got.SOCKS.Enabled {
			t.Fatalf("expected closed real loopback forced off, got %+v", got)
		}
	})
}

func TestHelperOwnerWatchdogCleansProxyAndFlushesDNS(t *testing.T) {
	fakeHome := shortTempDir(t, "ygd-")
	appExec, mihomoPath := createFakeAppBundle(t, fakeHome)
	workDir, configPath, controlSocket := createFakeAppSupport(t, fakeHome)

	ownerCmd := exec.Command("/bin/sleep", "30")
	if err := ownerCmd.Start(); err != nil {
		t.Fatalf("start dummy owner: %v", err)
	}
	ownerPID := ownerCmd.Process.Pid
	t.Cleanup(func() {
		if ownerCmd.Process != nil {
			_ = ownerCmd.Process.Kill()
			_ = ownerCmd.Wait()
		}
	})

	fake := newFakeNetworkSetup(map[string]macServiceProxyState{
		"Wi-Fi": {
			Web:       macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
			SecureWeb: macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
			SOCKS:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		},
	}, []string{"Wi-Fi"})

	sockPath := filepath.Join(fakeHome, "helper.sock")
	snapPath := filepath.Join(fakeHome, "proxy.json")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var clashAlive atomic.Bool
	clashAlive.Store(true)
	var dnsFlushes atomic.Int32

	uid := uint32(os.Getuid())
	gid := uint32(os.Getgid())
	srv := newHelperServer(ctx, helperOptions{
		SocketPath:        sockPath,
		ProxySnapshotPath: snapPath,
		PeerCreds: func(_ *net.UnixConn) (peerCredentials, error) {
			return peerCredentials{PID: ownerPID, UID: uid, GID: gid, ExecPath: appExec}, nil
		},
		LookupHomeDir:       func(_ uint32) (string, error) { return fakeHome, nil },
		ValidateCaller:      func(_ peerCredentials, _ string) error { return nil },
		ProcessAlive:        processAlive,
		WatchdogInterval:    30 * time.Millisecond,
		StopTimeout:         2 * time.Second,
		ControlReadyTimeout: 4 * time.Second,
		SkipChown:           true,
		RunNetworkSetup:     fake.run,
		LoopbackPortAlive:   func(port int) bool { return port == 7890 && clashAlive.Load() },
		FlushDNSCache:       func() { dnsFlushes.Add(1) },
	})

	go func() { _ = srv.serve(ctx) }()
	waitForSocket(t, sockPath)

	startResp := sendHelperRequest(t, sockPath, helperRequest{
		Action:        "start",
		MihomoPath:    mihomoPath,
		WorkDir:       workDir,
		ConfigPath:    configPath,
		ControlSocket: controlSocket,
		OwnerPid:      ownerPID,
	})
	if !startResp.OK || !startResp.Running || startResp.PID <= 0 {
		t.Fatalf("start failed: %+v", startResp)
	}
	mihomoPID := startResp.PID

	proxyResp := sendHelperRequest(t, sockPath, helperRequest{
		Action:    "set-system-proxy",
		HTTPPort:  7894,
		SOCKSPort: 7894,
	})
	if !proxyResp.OK {
		t.Fatalf("set-system-proxy failed: %+v", proxyResp)
	}

	// Simulate Clash dying before YG VPN gets killed -9.
	clashAlive.Store(false)
	if err := ownerCmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("kill owner: %v", err)
	}
	_ = ownerCmd.Wait()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := sendHelperRequest(t, sockPath, helperRequest{Action: "status"})
		got := fake.state("Wi-Fi")
		if st.OK && !st.Running && !processAlive(mihomoPID) &&
			!got.Web.Enabled && !got.SecureWeb.Enabled && !got.SOCKS.Enabled &&
			dnsFlushes.Load() > 0 {
			if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
				t.Fatalf("expected snapshot file removed after watchOwner cleanup, err=%v", err)
			}
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("watchOwner did not clean up mihomo/proxy/DNS: mihomoAlive=%v wifi=%+v flushes=%d",
		processAlive(mihomoPID), fake.state("Wi-Fi"), dnsFlushes.Load())
}

func TestHelperRestoreWorkDirOwnershipAndRejectsSymlinks(t *testing.T) {
	workDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	scopedProxyDir := filepath.Join(workDir, "providers", "abc123def456", "proxy-providers")
	scopedRuleDir := filepath.Join(workDir, "providers", "abc123def456", "rule-providers")
	legacyProxyDir := filepath.Join(workDir, "proxy-providers")
	legacyRuleDir := filepath.Join(workDir, "rule-providers")
	for _, dir := range []string{scopedProxyDir, scopedRuleDir, legacyProxyDir, legacyRuleDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	scopedProxyFile := filepath.Join(scopedProxyDir, "sub_1.yaml")
	scopedRuleFile := filepath.Join(scopedRuleDir, "rules_1.mrs")
	legacyProxyFile := filepath.Join(legacyProxyDir, "legacy.yaml")
	legacyRuleFile := filepath.Join(legacyRuleDir, "legacy.yaml")
	cacheFile := filepath.Join(workDir, "cache.db")
	configFile := filepath.Join(workDir, "config.yaml")
	for _, f := range []string{scopedProxyFile, scopedRuleFile, legacyProxyFile, legacyRuleFile, cacheFile, configFile} {
		if err := os.WriteFile(f, []byte("data"), 0o600); err != nil {
			t.Fatalf("write %s: %v", f, err)
		}
	}

	symlinkFile := filepath.Join(scopedProxyDir, "evil-file-link")
	if err := os.Symlink(outsideFile, symlinkFile); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	symlinkDir := filepath.Join(workDir, "providers", "evil-dir-link")
	if err := os.Symlink(outsideDir, symlinkDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	chowned := make(map[string][2]int)
	restoreWorkDirArtifacts(workDir, 501, 20, func(path string, uid, gid int) error {
		chowned[path] = [2]int{uid, gid}
		return nil
	})

	mustOwn := []string{
		filepath.Join(workDir, "providers"),
		filepath.Join(workDir, "providers", "abc123def456"),
		scopedProxyDir,
		scopedRuleDir,
		scopedProxyFile,
		scopedRuleFile,
		legacyProxyDir,
		legacyProxyFile,
		legacyRuleDir,
		legacyRuleFile,
		cacheFile,
	}
	for _, p := range mustOwn {
		got, ok := chowned[p]
		if !ok {
			t.Fatalf("expected %s to be chowned, got map=%v", p, chowned)
		}
		if got != [2]int{501, 20} {
			t.Fatalf("expected %s chowned to 501:20, got %v", p, got)
		}
	}

	mustNotOwn := []string{
		symlinkFile,
		symlinkDir,
		outsideDir,
		outsideFile,
		configFile,
	}
	for _, p := range mustNotOwn {
		if _, ok := chowned[p]; ok {
			t.Fatalf("path %s must NOT be chowned", p)
		}
	}
}

func TestHelperStopRestoresProviderOwnershipBeforeReply(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fakeHome := shortTempDir(t, "ygc-")
	appExec, mihomoPath := createFakeAppBundle(t, fakeHome)
	workDir, configPath, controlSocket := createFakeAppSupport(t, fakeHome)

	// Pre-create a provider cache file inside workDir as if root yg-mihomo created it during the run.
	provFile := filepath.Join(workDir, "providers", "deadbeef1234", "rule-providers", "gfw.yaml")
	if err := os.MkdirAll(filepath.Dir(provFile), 0o700); err != nil {
		t.Fatalf("mkdir provider dir: %v", err)
	}
	if err := os.WriteFile(provFile, []byte("payload: []\n"), 0o600); err != nil {
		t.Fatalf("write provider file: %v", err)
	}
	realProvFile, err := filepath.EvalSymlinks(provFile)
	if err != nil {
		t.Fatalf("eval symlinks: %v", err)
	}

	helperSock := filepath.Join(fakeHome, "h.sock")

	var mu sync.Mutex
	chowned := make(map[string][2]int)

	creds := peerCredentials{
		PID:      os.Getpid(),
		UID:      uint32(os.Getuid()),
		GID:      uint32(os.Getgid()),
		ExecPath: appExec,
	}
	srv := newHelperServer(ctx, helperOptions{
		SocketPath: helperSock,
		PeerCreds:  func(*net.UnixConn) (peerCredentials, error) { return creds, nil },
		LookupHomeDir: func(uint32) (string, error) {
			return fakeHome, nil
		},
		ValidateCaller: func(peerCredentials, string) error { return nil },
		ProcessAlive:   func(int) bool { return true },
		ChownPath: func(path string, uid, gid int) error {
			mu.Lock()
			chowned[path] = [2]int{uid, gid}
			mu.Unlock()
			return nil
		},
		WatchdogInterval: 50 * time.Millisecond,
	})

	errCh := make(chan error, 1)
	go func() { errCh <- srv.serve(ctx) }()
	waitForSocket(t, helperSock)

	startResp := sendHelperRequest(t, helperSock, helperRequest{
		Action:        "start",
		MihomoPath:    mihomoPath,
		WorkDir:       workDir,
		ConfigPath:    configPath,
		ControlSocket: controlSocket,
		OwnerPid:      os.Getpid(),
	})
	if !startResp.OK || !startResp.Running {
		t.Fatalf("start failed: %+v", startResp)
	}

	stopResp := sendHelperRequest(t, helperSock, helperRequest{Action: "stop"})
	if !stopResp.OK || stopResp.Running {
		t.Fatalf("stop failed: %+v", stopResp)
	}

	mu.Lock()
	got, ok := chowned[realProvFile]
	mu.Unlock()
	if !ok {
		t.Fatalf("expected %s to be chowned synchronously before stop returned; chowned=%v", realProvFile, chowned)
	}
	if got != [2]int{int(creds.UID), int(creds.GID)} {
		t.Fatalf("expected chown to %d:%d, got %v", creds.UID, creds.GID, got)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("serve exited with error: %v", err)
	}
}

func TestHelperBootRecoveryFromPersistedSnapshot(t *testing.T) {
	clashInitial := macServiceProxyState{
		Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		BypassDomains: []string{"127.0.0.1", "localhost", "<local>"},
	}
	ygActive := macServiceProxyState{
		Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7894},
		SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7894},
		SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7894},
		BypassDomains: []string{"127.0.0.1", "localhost", "*.local"},
	}

	// Obtain a genuinely dead PID by running a short-lived command to completion.
	deadCmd := exec.Command("/usr/bin/true")
	if err := deadCmd.Run(); err != nil {
		t.Fatalf("run /usr/bin/true: %v", err)
	}
	deadPID := deadCmd.Process.Pid

	cases := []struct {
		name     string
		snapshot persistedProxySnapshot
	}{
		{
			name: "dead_owner_pid",
			snapshot: persistedProxySnapshot{
				Version:       1,
				OwnerPid:      deadPID,
				OwnerExecPath: "/Applications/YG VPN.app/Contents/MacOS/YG VPN",
				Services: map[string]managedServiceProxy{
					"Wi-Fi": {
						Original:         clashInitial,
						WrittenHTTPPort:  7894,
						WrittenSOCKSPort: 7894,
					},
				},
			},
		},
		{
			name: "legacy_snapshot_without_owner_fields",
			snapshot: persistedProxySnapshot{
				Version: 1,
				Services: map[string]managedServiceProxy{
					"Wi-Fi": {
						Original:         clashInitial,
						WrittenHTTPPort:  7894,
						WrittenSOCKSPort: 7894,
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := shortTempDir(t, "ygb-")
			sockPath := filepath.Join(dir, "helper.sock")
			snapPath := filepath.Join(dir, "helper-proxy.json")

			raw, err := json.Marshal(tc.snapshot)
			if err != nil {
				t.Fatalf("marshal snapshot: %v", err)
			}
			if err := os.WriteFile(snapPath, raw, 0o600); err != nil {
				t.Fatalf("write snapshot: %v", err)
			}

			fake := newFakeNetworkSetup(map[string]macServiceProxyState{
				"Wi-Fi": ygActive,
			}, []string{"Wi-Fi"})
			var dnsFlushes atomic.Int32

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			srv := newHelperServer(ctx, helperOptions{
				SocketPath:        sockPath,
				ProxySnapshotPath: snapPath,
				RunNetworkSetup:   fake.run,
				LoopbackPortAlive: func(port int) bool { return port == 7890 },
				FlushDNSCache:     func() { dnsFlushes.Add(1) },
			})

			errCh := make(chan error, 1)
			go func() { errCh <- srv.serve(ctx) }()
			waitForSocket(t, sockPath)

			// No IPC requests are sent: recovery must already have completed during startup.
			if got := fake.state("Wi-Fi"); !reflect.DeepEqual(got, clashInitial) {
				t.Fatalf("Wi-Fi not restored on boot:\n got=%+v\nwant=%+v", got, clashInitial)
			}
			if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
				t.Fatalf("expected persisted snapshot to be deleted after boot recovery, err=%v", err)
			}
			if dnsFlushes.Load() != 1 {
				t.Fatalf("expected 1 DNS flush during boot recovery, got %d", dnsFlushes.Load())
			}

			cancel()
			if err := <-errCh; err != nil {
				t.Fatalf("serve exited with error: %v", err)
			}
		})
	}
}

func TestHelperPersistedSnapshotRetainedWhileOwnerAlive(t *testing.T) {
	clashInitial := macServiceProxyState{
		Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		BypassDomains: []string{"127.0.0.1", "localhost"},
	}
	ygActive := macServiceProxyState{
		Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7894},
		SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7894},
		SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7894},
		BypassDomains: []string{"127.0.0.1", "localhost", "*.local"},
	}

	t.Run("retained_until_daemon_cancelled", func(t *testing.T) {
		dir := shortTempDir(t, "ygl-")
		sockPath := filepath.Join(dir, "helper.sock")
		snapPath := filepath.Join(dir, "helper-proxy.json")

		execPath, err := procPIDPath(os.Getpid())
		if err != nil {
			execPath = ""
		}
		raw, err := json.Marshal(persistedProxySnapshot{
			Version:       1,
			OwnerPid:      os.Getpid(),
			OwnerExecPath: execPath,
			Services: map[string]managedServiceProxy{
				"Ethernet": {
					Original:         clashInitial,
					WrittenHTTPPort:  7894,
					WrittenSOCKSPort: 7894,
				},
			},
		})
		if err != nil {
			t.Fatalf("marshal snapshot: %v", err)
		}
		if err := os.WriteFile(snapPath, raw, 0o600); err != nil {
			t.Fatalf("write snapshot: %v", err)
		}

		fake := newFakeNetworkSetup(map[string]macServiceProxyState{
			"Ethernet": ygActive,
		}, []string{"Ethernet"})
		var dnsFlushes atomic.Int32

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		srv := newHelperServer(ctx, helperOptions{
			SocketPath:        sockPath,
			ProxySnapshotPath: snapPath,
			ProcessExecPath:   procPIDPath,
			RunNetworkSetup:   fake.run,
			WatchdogInterval:  10 * time.Second,
			LoopbackPortAlive: func(port int) bool { return port == 7890 },
			FlushDNSCache:     func() { dnsFlushes.Add(1) },
		})

		errCh := make(chan error, 1)
		go func() { errCh <- srv.serve(ctx) }()
		waitForSocket(t, sockPath)

		time.Sleep(120 * time.Millisecond)

		if got := fake.state("Ethernet"); !reflect.DeepEqual(got, ygActive) {
			t.Fatalf("live owner proxy was unexpectedly cleared on startup: %+v", got)
		}
		if _, err := os.Stat(snapPath); err != nil {
			t.Fatalf("expected snapshot file retained while owner alive, err=%v", err)
		}
		if dnsFlushes.Load() != 0 {
			t.Fatalf("expected 0 DNS flushes while owner alive, got %d", dnsFlushes.Load())
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("serve exited with error: %v", err)
		}
		if got := fake.state("Ethernet"); !reflect.DeepEqual(got, clashInitial) {
			t.Fatalf("Ethernet not restored on daemon shutdown:\n got=%+v\nwant=%+v", got, clashInitial)
		}
		if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
			t.Fatalf("expected snapshot deleted on daemon shutdown, err=%v", err)
		}
	})

	t.Run("restarted_helper_watches_live_owner_until_exit", func(t *testing.T) {
		ownerCmd := exec.Command("/bin/sleep", "30")
		if err := ownerCmd.Start(); err != nil {
			t.Fatalf("start owner: %v", err)
		}
		ownerPID := ownerCmd.Process.Pid
		t.Cleanup(func() {
			if ownerCmd.Process != nil {
				_ = ownerCmd.Process.Kill()
				_ = ownerCmd.Wait()
			}
		})

		dir := shortTempDir(t, "ygr-")
		sockPath := filepath.Join(dir, "helper.sock")
		snapPath := filepath.Join(dir, "helper-proxy.json")

		execPath, err := procPIDPath(ownerPID)
		if err != nil {
			execPath = ""
		}
		raw, err := json.Marshal(persistedProxySnapshot{
			Version:       1,
			OwnerPid:      ownerPID,
			OwnerExecPath: execPath,
			Services: map[string]managedServiceProxy{
				"Ethernet": {
					Original:         clashInitial,
					WrittenHTTPPort:  7894,
					WrittenSOCKSPort: 7894,
				},
			},
		})
		if err != nil {
			t.Fatalf("marshal snapshot: %v", err)
		}
		if err := os.WriteFile(snapPath, raw, 0o600); err != nil {
			t.Fatalf("write snapshot: %v", err)
		}

		fake := newFakeNetworkSetup(map[string]macServiceProxyState{
			"Ethernet": ygActive,
		}, []string{"Ethernet"})
		var dnsFlushes atomic.Int32

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		srv := newHelperServer(ctx, helperOptions{
			SocketPath:        sockPath,
			ProxySnapshotPath: snapPath,
			ProcessExecPath:   procPIDPath,
			RunNetworkSetup:   fake.run,
			WatchdogInterval:  10 * time.Second,
			LoopbackPortAlive: func(port int) bool { return port == 7890 },
			FlushDNSCache:     func() { dnsFlushes.Add(1) },
		})

		errCh := make(chan error, 1)
		go func() { errCh <- srv.serve(ctx) }()
		waitForSocket(t, sockPath)

		time.Sleep(100 * time.Millisecond)
		if got := fake.state("Ethernet"); !reflect.DeepEqual(got, ygActive) {
			t.Fatalf("live owner proxy cleared prematurely: %+v", got)
		}

		if err := ownerCmd.Process.Signal(syscall.SIGKILL); err != nil {
			t.Fatalf("kill owner: %v", err)
		}
		_ = ownerCmd.Wait()

		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if reflect.DeepEqual(fake.state("Ethernet"), clashInitial) && dnsFlushes.Load() > 0 {
				if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
					t.Fatalf("expected snapshot removed after owner exit, err=%v", err)
				}
				cancel()
				if err := <-errCh; err != nil {
					t.Fatalf("serve exited with error: %v", err)
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("restarted helper watchdog did not restore proxy after owner exit; state=%+v flushes=%d",
			fake.state("Ethernet"), dnsFlushes.Load())
	})
}

func TestHelperKqueueSIGKILLFastRecovery(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("kqueue EVFILT_PROC test requires macOS")
	}

	fakeHome := shortTempDir(t, "ygk-")
	appExec, mihomoPath := createFakeAppBundle(t, fakeHome)
	workDir, configPath, controlSocket := createFakeAppSupport(t, fakeHome)

	ownerCmd := exec.Command("/bin/sleep", "30")
	if err := ownerCmd.Start(); err != nil {
		t.Fatalf("start owner sleep: %v", err)
	}
	ownerPID := ownerCmd.Process.Pid
	t.Cleanup(func() {
		if ownerCmd.Process != nil {
			_ = ownerCmd.Process.Kill()
			_ = ownerCmd.Wait()
		}
	})

	clashInitial := macServiceProxyState{
		Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		BypassDomains: []string{"127.0.0.1", "localhost"},
	}
	fake := newFakeNetworkSetup(map[string]macServiceProxyState{
		"Wi-Fi": clashInitial,
	}, []string{"Wi-Fi"})

	sockPath := filepath.Join(fakeHome, "helper.sock")
	snapPath := filepath.Join(fakeHome, "proxy.json")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dnsFlushes atomic.Int32
	uid := uint32(os.Getuid())
	gid := uint32(os.Getgid())

	// Omit ProcessAlive so newHelperServer wires the real kqueue waitProcessExit.
	// Use a 10s WatchdogInterval to prove recovery is driven by kqueue, not polling.
	srv := newHelperServer(ctx, helperOptions{
		SocketPath:        sockPath,
		ProxySnapshotPath: snapPath,
		PeerCreds: func(_ *net.UnixConn) (peerCredentials, error) {
			return peerCredentials{PID: ownerPID, UID: uid, GID: gid, ExecPath: appExec}, nil
		},
		LookupHomeDir:       func(_ uint32) (string, error) { return fakeHome, nil },
		ValidateCaller:      func(_ peerCredentials, _ string) error { return nil },
		WatchdogInterval:    10 * time.Second,
		StopTimeout:         2 * time.Second,
		ControlReadyTimeout: 4 * time.Second,
		SkipChown:           true,
		RunNetworkSetup:     fake.run,
		LoopbackPortAlive:   func(port int) bool { return port == 7890 },
		FlushDNSCache:       func() { dnsFlushes.Add(1) },
	})

	errCh := make(chan error, 1)
	go func() { errCh <- srv.serve(ctx) }()
	waitForSocket(t, sockPath)

	startResp := sendHelperRequest(t, sockPath, helperRequest{
		Action:        "start",
		MihomoPath:    mihomoPath,
		WorkDir:       workDir,
		ConfigPath:    configPath,
		ControlSocket: controlSocket,
		OwnerPid:      ownerPID,
	})
	if !startResp.OK || !startResp.Running || startResp.PID <= 0 {
		t.Fatalf("start failed: %+v", startResp)
	}
	mihomoPID := startResp.PID

	proxyResp := sendHelperRequest(t, sockPath, helperRequest{
		Action:    "set-system-proxy",
		HTTPPort:  7894,
		SOCKSPort: 7894,
	})
	if !proxyResp.OK {
		t.Fatalf("set-system-proxy failed: %+v", proxyResp)
	}

	killedAt := time.Now()
	if err := ownerCmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("kill owner: %v", err)
	}
	_ = ownerCmd.Wait()

	const maxRecovery = 500 * time.Millisecond
	deadline := killedAt.Add(maxRecovery)
	for time.Now().Before(deadline) {
		st := sendHelperRequest(t, sockPath, helperRequest{Action: "status"})
		if st.OK && !st.Running && !processAlive(mihomoPID) &&
			reflect.DeepEqual(fake.state("Wi-Fi"), clashInitial) &&
			dnsFlushes.Load() > 0 {
			if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
				t.Fatalf("expected snapshot file removed after kqueue recovery, err=%v", err)
			}
			t.Logf("kqueue SIGKILL recovery completed in %v", time.Since(killedAt))
			cancel()
			if err := <-errCh; err != nil {
				t.Fatalf("serve exited with error: %v", err)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("kqueue recovery exceeded %v (elapsed=%v, mihomoAlive=%v, wifi=%+v, flushes=%d)",
		maxRecovery, time.Since(killedAt), processAlive(mihomoPID), fake.state("Wi-Fi"), dnsFlushes.Load())
}

func TestWaitProcessExitKqueueCancelAndPIDReuseGuard(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("kqueue EVFILT_PROC test requires macOS")
	}

	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})

	t.Run("post_register_pid_reuse_returns_immediately", func(t *testing.T) {
		start := time.Now()
		ctx := withProcessExitCheck(context.Background(), func() bool { return false })
		exited, supported := waitProcessExit(ctx, pid)
		if !supported || !exited {
			t.Fatalf("expected (true, true) on PID reuse mismatch, got (%v, %v)", exited, supported)
		}
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("PID reuse guard took too long: %v", elapsed)
		}
	})

	t.Run("ctx_cancel_wakes_immediately_without_blocking", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan [2]bool, 1)
		go func() {
			exited, supported := waitProcessExit(ctx, pid)
			done <- [2]bool{exited, supported}
		}()
		time.Sleep(30 * time.Millisecond)
		cancelledAt := time.Now()
		cancel()
		select {
		case res := <-done:
			if res[0] || !res[1] {
				t.Fatalf("expected (false, true) on ctx cancel, got (%v, %v)", res[0], res[1])
			}
			if elapsed := time.Since(cancelledAt); elapsed > 200*time.Millisecond {
				t.Fatalf("ctx cancel wakeup took too long: %v", elapsed)
			}
		case <-time.After(1 * time.Second):
			t.Fatal("waitProcessExit blocked after ctx cancel")
		}
	})
}

func TestHelperStopNotBlockedBySlowClearSystemProxy(t *testing.T) {
	fakeHome := shortTempDir(t, "ygl-")
	appExec, mihomoPath := createFakeAppBundle(t, fakeHome)
	workDir, configPath, controlSocket := createFakeAppSupport(t, fakeHome)
	sockPath := filepath.Join(fakeHome, "helper.sock")
	snapPath := filepath.Join(fakeHome, "proxy.json")

	clashInitial := macServiceProxyState{
		Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		BypassDomains: []string{"127.0.0.1", "localhost"},
	}
	fake := newFakeNetworkSetup(map[string]macServiceProxyState{
		"Wi-Fi": clashInitial,
	}, []string{"Wi-Fi"})

	var blockClear atomic.Bool
	enteredClear := make(chan struct{})
	releaseClear := make(chan struct{})
	var enterOnce sync.Once
	t.Cleanup(func() {
		select {
		case <-releaseClear:
		default:
			close(releaseClear)
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	uid := uint32(os.Getuid())
	gid := uint32(os.Getgid())
	srv := newHelperServer(ctx, helperOptions{
		SocketPath:        sockPath,
		ProxySnapshotPath: snapPath,
		PeerCreds: func(_ *net.UnixConn) (peerCredentials, error) {
			return peerCredentials{PID: os.Getpid(), UID: uid, GID: gid, ExecPath: appExec}, nil
		},
		LookupHomeDir:       func(_ uint32) (string, error) { return fakeHome, nil },
		ValidateCaller:      func(_ peerCredentials, _ string) error { return nil },
		ProcessAlive:        func(int) bool { return true },
		WatchdogInterval:    200 * time.Millisecond,
		StopTimeout:         2 * time.Second,
		ControlReadyTimeout: 4 * time.Second,
		SkipChown:           true,
		LoopbackPortAlive:   func(port int) bool { return port == 7890 },
		RunNetworkSetup: func(args ...string) ([]byte, error) {
			if blockClear.Load() && len(args) > 0 && args[0] == "-setwebproxystate" {
				enterOnce.Do(func() { close(enteredClear) })
				<-releaseClear
			}
			return fake.run(args...)
		},
	})

	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.serve(ctx) }()
	waitForSocket(t, sockPath)

	startResp := sendHelperRequest(t, sockPath, helperRequest{
		Action:        "start",
		MihomoPath:    mihomoPath,
		WorkDir:       workDir,
		ConfigPath:    configPath,
		ControlSocket: controlSocket,
		OwnerPid:      os.Getpid(),
	})
	if !startResp.OK || !startResp.Running || startResp.PID <= 0 {
		t.Fatalf("start failed: %+v", startResp)
	}
	mihomoPID := startResp.PID

	proxyResp := sendHelperRequest(t, sockPath, helperRequest{
		Action:    "set-system-proxy",
		HTTPPort:  7894,
		SOCKSPort: 7894,
	})
	if !proxyResp.OK {
		t.Fatalf("set-system-proxy failed: %+v", proxyResp)
	}

	// Block clear-system-proxy inside RunNetworkSetup while holding proxyMu.
	blockClear.Store(true)
	clearDone := make(chan helperResponse, 1)
	go func() {
		clearDone <- sendHelperRequest(t, sockPath, helperRequest{Action: "clear-system-proxy"})
	}()

	select {
	case <-enteredClear:
	case <-time.After(2 * time.Second):
		t.Fatal("clear-system-proxy did not reach slow RunNetworkSetup")
	}

	// Concurrent stop must complete immediately without waiting for clear-system-proxy.
	stopDone := make(chan helperResponse, 1)
	go func() {
		stopDone <- sendHelperRequest(t, sockPath, helperRequest{Action: "stop"})
	}()

	select {
	case stopResp := <-stopDone:
		if !stopResp.OK || stopResp.Running || stopResp.PID != 0 {
			t.Fatalf("stop failed while clear-system-proxy was blocked: %+v", stopResp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stop request blocked on slow clear-system-proxy (lock contention)")
	}
	if processAlive(mihomoPID) {
		t.Fatalf("yg-mihomo PID %d still alive after stop", mihomoPID)
	}

	// Verify clear-system-proxy is still blocked until we release it.
	select {
	case resp := <-clearDone:
		t.Fatalf("clear-system-proxy finished unexpectedly early: %+v", resp)
	default:
	}

	close(releaseClear)
	select {
	case clearResp := <-clearDone:
		if !clearResp.OK {
			t.Fatalf("clear-system-proxy failed after release: %+v", clearResp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for clear-system-proxy after release")
	}
	if got := fake.state("Wi-Fi"); !reflect.DeepEqual(got, clashInitial) {
		t.Fatalf("Wi-Fi not restored after clear release:\n got=%+v\nwant=%+v", got, clashInitial)
	}

	cancel()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("serve exited with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for helperServer shutdown")
	}
}

func TestHelperClearSystemProxyRetainsFailedServicesAndRetries(t *testing.T) {
	ethInitial := macServiceProxyState{
		Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		BypassDomains: []string{"127.0.0.1", "localhost", "<local>"},
	}
	wifiInitial := macServiceProxyState{
		AutoProxyEnabled: true,
		AutoProxyURL:     "http://127.0.0.1:7890/pac",
		AutoDiscoveryOn:  true,
	}
	creds := peerCredentials{PID: 24680, ExecPath: "/Applications/YG VPN.app/Contents/MacOS/YG VPN"}

	cases := []struct {
		name     string
		failPred func(args []string) bool
	}{
		{
			name: "write_error_on_service_a",
			failPred: func(args []string) bool {
				return len(args) > 1 && args[1] == "Ethernet" && strings.HasPrefix(args[0], "-set")
			},
		},
		{
			name: "read_error_on_service_a",
			failPred: func(args []string) bool {
				return len(args) > 1 && args[1] == "Ethernet"
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			fake := newFakeNetworkSetup(map[string]macServiceProxyState{
				"Ethernet": ethInitial,
				"Wi-Fi":    wifiInitial,
			}, []string{"Ethernet", "Wi-Fi"})

			var failServiceA atomic.Bool
			var dnsFlushes atomic.Int32
			snapPath := filepath.Join(t.TempDir(), "helper-proxy.json")

			srv := newHelperServer(ctx, helperOptions{
				ProxySnapshotPath: snapPath,
				ProcessAlive:      func(int) bool { return true },
				WatchdogInterval:  100 * time.Millisecond,
				LoopbackPortAlive: func(port int) bool { return port == 7890 },
				FlushDNSCache:     func() { dnsFlushes.Add(1) },
				RunNetworkSetup: func(args ...string) ([]byte, error) {
					if failServiceA.Load() && tc.failPred(args) {
						return nil, errors.New("simulated networksetup failure on Ethernet")
					}
					return fake.run(args...)
				},
			})

			if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
				t.Fatalf("setSystemProxy failed: %v", err)
			}

			// Fail Ethernet while allowing Wi-Fi to restore cleanly.
			failServiceA.Store(true)
			if err := srv.clearSystemProxy(); err == nil {
				t.Fatal("expected partial clearSystemProxy to return error")
			}

			// Wi-Fi must be restored and DNS cache flushed for it.
			gotWifi := fake.state("Wi-Fi")
			if gotWifi.Web.Enabled || gotWifi.SecureWeb.Enabled || gotWifi.SOCKS.Enabled ||
				gotWifi.AutoProxyEnabled != wifiInitial.AutoProxyEnabled ||
				gotWifi.AutoProxyURL != wifiInitial.AutoProxyURL ||
				gotWifi.AutoDiscoveryOn != wifiInitial.AutoDiscoveryOn ||
				len(gotWifi.BypassDomains) != 0 {
				t.Fatalf("Wi-Fi not restored on partial failure:\n got=%+v\nwant=%+v", gotWifi, wifiInitial)
			}
			if dnsFlushes.Load() != 1 {
				t.Fatalf("expected 1 DNS flush for restored service B, got %d", dnsFlushes.Load())
			}

			// In-memory snapshots must retain ONLY Ethernet.
			srv.proxyMu.Lock()
			if len(srv.proxySnapshots) != 1 {
				srv.proxyMu.Unlock()
				t.Fatalf("expected 1 retained snapshot (Ethernet), got %v", srv.proxySnapshots)
			}
			if _, ok := srv.proxySnapshots["Ethernet"]; !ok {
				srv.proxyMu.Unlock()
				t.Fatalf("expected Ethernet retained in proxySnapshots, got %v", srv.proxySnapshots)
			}
			if _, ok := srv.proxySnapshots["Wi-Fi"]; ok {
				srv.proxyMu.Unlock()
				t.Fatalf("expected Wi-Fi removed from proxySnapshots, got %v", srv.proxySnapshots)
			}
			srv.proxyMu.Unlock()

			// Persisted snapshot file must exist and retain ONLY Ethernet.
			persisted, ok := loadProxySnapshotFile(snapPath)
			if !ok {
				t.Fatalf("expected persisted snapshot file %s to remain after partial failure", snapPath)
			}
			if len(persisted.Services) != 1 {
				t.Fatalf("expected 1 persisted service, got %v", persisted.Services)
			}
			if _, ok := persisted.Services["Ethernet"]; !ok {
				t.Fatalf("expected Ethernet in persisted snapshot, got %v", persisted.Services)
			}

			// Retry once Ethernet stops failing -> Ethernet restores and snapshot file is deleted.
			failServiceA.Store(false)
			if err := srv.clearSystemProxy(); err != nil {
				t.Fatalf("retry clearSystemProxy failed: %v", err)
			}
			if gotEth := fake.state("Ethernet"); !reflect.DeepEqual(gotEth, ethInitial) {
				t.Fatalf("Ethernet not restored on retry:\n got=%+v\nwant=%+v", gotEth, ethInitial)
			}
			srv.proxyMu.Lock()
			remLen := len(srv.proxySnapshots)
			ownerPid := srv.proxyOwnerPid
			ownerExec := srv.proxyOwnerExecPath
			srv.proxyMu.Unlock()
			if remLen != 0 || ownerPid != 0 || ownerExec != "" {
				t.Fatalf("expected proxy state cleared after full retry: len=%d ownerPid=%d ownerExec=%q", remLen, ownerPid, ownerExec)
			}
			if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
				t.Fatalf("expected snapshot file removed after full retry, err=%v", err)
			}
			if dnsFlushes.Load() != 2 {
				t.Fatalf("expected 2 DNS flushes after retry, got %d", dnsFlushes.Load())
			}
		})
	}
}

func TestHelperCodeSignVerification(t *testing.T) {
	t.Run("rejects_fake_home_app_caller", func(t *testing.T) {
		fakeHome := t.TempDir()
		appExec, _ := createFakeAppBundle(t, filepath.Join(fakeHome, "dev"))
		realExec, err := filepath.EvalSymlinks(appExec)
		if err != nil {
			t.Fatalf("eval symlinks: %v", err)
		}
		creds := peerCredentials{
			PID:      os.Getpid(),
			UID:      uint32(os.Getuid()),
			GID:      uint32(os.Getgid()),
			ExecPath: appExec,
		}

		// Direct validation passes when VerifyCodeSign accepts and receives expected bundle ID.
		var gotTarget, gotID string
		if err := validateCallerAppWithVerifier(creds, fakeHome, func(target, expectedID string) error {
			gotTarget = target
			gotID = expectedID
			return nil
		}); err != nil {
			t.Fatalf("expected valid caller when code sign passes, got: %v", err)
		}
		if gotTarget != realExec || gotID != helperCallerBundleID {
			t.Fatalf("unexpected verifier args: target=%q id=%q, want (%q, %q)", gotTarget, gotID, realExec, helperCallerBundleID)
		}

		// Direct validation rejects fake $HOME/YG VPN.app when VerifyCodeSign fails.
		signErr := errors.New("code signature team identifier mismatch")
		if err := validateCallerAppWithVerifier(creds, fakeHome, func(string, string) error {
			return signErr
		}); err == nil || !strings.Contains(err.Error(), "code signature") {
			t.Fatalf("expected code signature rejection, got: %v", err)
		}

		// Full IPC server uses VerifyCodeSign when ValidateCaller is not overridden.
		sockDir := shortTempDir(t, "ygcs-")
		sockPath := filepath.Join(sockDir, "h.sock")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var rejectCaller atomic.Bool
		rejectCaller.Store(true)
		srv := newHelperServer(ctx, helperOptions{
			SocketPath:    sockPath,
			PeerCreds:     func(*net.UnixConn) (peerCredentials, error) { return creds, nil },
			LookupHomeDir: func(uint32) (string, error) { return fakeHome, nil },
			VerifyCodeSign: func(targetPath, expectedIdentifier string) error {
				if expectedIdentifier != helperCallerBundleID {
					return fmt.Errorf("unexpected identifier %q", expectedIdentifier)
				}
				if rejectCaller.Load() {
					return signErr
				}
				return nil
			},
		})
		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.serve(ctx) }()
		waitForSocket(t, sockPath)

		rejected := sendHelperRequest(t, sockPath, helperRequest{Action: "ping"})
		if rejected.OK || !strings.Contains(rejected.Error, "unauthorized caller") || !strings.Contains(rejected.Error, "code signature") {
			t.Fatalf("expected fake home app rejected by VerifyCodeSign, got: %+v", rejected)
		}

		rejectCaller.Store(false)
		accepted := sendHelperRequest(t, sockPath, helperRequest{Action: "ping"})
		if !accepted.OK || accepted.Version != helperProtocolVersion {
			t.Fatalf("expected verified caller accepted, got: %+v", accepted)
		}

		cancel()
		if err := <-serveDone; err != nil {
			t.Fatalf("serve exited with error: %v", err)
		}
	})

	t.Run("rejects_tampered_mihomo_on_start", func(t *testing.T) {
		fakeHome := shortTempDir(t, "ygcm-")
		appExec, mihomoPath := createFakeAppBundle(t, fakeHome)
		workDir, configPath, controlSocket := createFakeAppSupport(t, fakeHome)
		realMihomo, err := filepath.EvalSymlinks(mihomoPath)
		if err != nil {
			t.Fatalf("eval symlinks: %v", err)
		}
		creds := peerCredentials{
			PID:      os.Getpid(),
			UID:      uint32(os.Getuid()),
			GID:      uint32(os.Getgid()),
			ExecPath: appExec,
		}
		req := helperRequest{
			Action:        "start",
			MihomoPath:    mihomoPath,
			WorkDir:       workDir,
			ConfigPath:    configPath,
			ControlSocket: controlSocket,
			OwnerPid:      creds.PID,
		}

		var gotTarget, gotID string
		if _, err := validateStartPathsWithVerifier(req, creds, fakeHome, func(target, expectedID string) error {
			gotTarget = target
			gotID = expectedID
			return nil
		}); err != nil {
			t.Fatalf("expected valid start paths when mihomo signature passes, got: %v", err)
		}
		if gotTarget != realMihomo || gotID != "" {
			t.Fatalf("unexpected mihomo verifier args: target=%q id=%q, want (%q, \"\")", gotTarget, gotID, realMihomo)
		}

		tamperErr := errors.New("code signature verification failed: invalid signature")
		if _, err := validateStartPathsWithVerifier(req, creds, fakeHome, func(string, string) error {
			return tamperErr
		}); err == nil || !strings.Contains(err.Error(), "mihomo code signature rejected") {
			t.Fatalf("expected tampered mihomo rejection, got: %v", err)
		}

		// End-to-end IPC start rejects tampered yg-mihomo while ping still succeeds.
		sockPath := filepath.Join(fakeHome, "helper.sock")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		srv := newHelperServer(ctx, helperOptions{
			SocketPath:          sockPath,
			PeerCreds:           func(*net.UnixConn) (peerCredentials, error) { return creds, nil },
			LookupHomeDir:       func(uint32) (string, error) { return fakeHome, nil },
			ValidateCaller:      func(peerCredentials, string) error { return nil },
			VerifyCodeSign:      func(string, string) error { return tamperErr },
			ProcessAlive:        func(int) bool { return true },
			SkipChown:           true,
			StopTimeout:         2 * time.Second,
			ControlReadyTimeout: 2 * time.Second,
		})
		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.serve(ctx) }()
		waitForSocket(t, sockPath)

		startResp := sendHelperRequest(t, sockPath, req)
		if startResp.OK || startResp.Running || !strings.Contains(startResp.Error, "mihomo code signature rejected") {
			t.Fatalf("expected IPC start rejected for tampered yg-mihomo, got: %+v", startResp)
		}

		cancel()
		if err := <-serveDone; err != nil {
			t.Fatalf("serve exited with error: %v", err)
		}
	})

	t.Run("parse_codesign_dvv_output_and_metadata", func(t *testing.T) {
		signedAppOutput := strings.Join([]string{
			"Executable=/Applications/YG VPN.app/Contents/MacOS/YG VPN",
			"Identifier=com.winjay.personalvpn",
			"Format=app bundle with Mach-O thin (arm64)",
			"Authority=Developer ID Application: Example Corp (TEAM123456)",
			"TeamIdentifier=TEAM123456",
			"Sealed Resources version=2 rules=13 files=48",
		}, "\n")
		appInfo := parseCodeSignInfo(signedAppOutput)
		if appInfo.Identifier != "com.winjay.personalvpn" || appInfo.TeamIdentifier != "TEAM123456" {
			t.Fatalf("unexpected parsed app info: %+v", appInfo)
		}
		if !hasRealTeamIdentifier(appInfo.TeamIdentifier) {
			t.Fatalf("expected real TeamIdentifier for %q", appInfo.TeamIdentifier)
		}
		if err := verifyCodeSignMetadata(appInfo, "TEAM123456", helperCallerBundleID); err != nil {
			t.Fatalf("expected matching app signature to pass, got: %v", err)
		}
		if err := verifyCodeSignMetadata(appInfo, "OTHER99999", helperCallerBundleID); err == nil {
			t.Fatal("expected mismatched TeamIdentifier to fail")
		}
		if err := verifyCodeSignMetadata(appInfo, "TEAM123456", "com.other.app"); err == nil {
			t.Fatal("expected mismatched Identifier to fail")
		}

		signedMihomoOutput := "Executable=/Applications/YG VPN.app/Contents/MacOS/yg-mihomo\nIdentifier=yg-mihomo\nTeamIdentifier=TEAM123456\n"
		mihomoInfo := parseCodeSignInfo(signedMihomoOutput)
		if err := verifyCodeSignMetadata(mihomoInfo, "TEAM123456", ""); err != nil {
			t.Fatalf("expected matching mihomo TeamIdentifier to pass, got: %v", err)
		}
		if err := verifyCodeSignMetadata(mihomoInfo, "OTHER99999", ""); err == nil {
			t.Fatal("expected mismatched mihomo TeamIdentifier to fail")
		}

		adhocOutput := "Executable=/usr/bin/true\nIdentifier=com.apple.true\nTeamIdentifier=not set\n"
		adhocInfo := parseCodeSignInfo(adhocOutput)
		if adhocInfo.Identifier != "com.apple.true" || adhocInfo.TeamIdentifier != "not set" {
			t.Fatalf("unexpected adhoc info: %+v", adhocInfo)
		}
		if hasRealTeamIdentifier(adhocInfo.TeamIdentifier) || hasRealTeamIdentifier("") {
			t.Fatal("expected 'not set' and empty string not to count as real TeamIdentifier")
		}
		if err := verifyCodeSignMetadata(adhocInfo, "TEAM123456", ""); err == nil {
			t.Fatal("expected ad-hoc 'not set' target rejected when helper has real TeamIdentifier")
		}
		if err := verifyCodeSignMetadata(parseCodeSignInfo("code object is not signed at all"), "TEAM123456", ""); err == nil {
			t.Fatal("expected unsigned output rejected")
		}
	})
}

func TestHelperFlushDNSActionAndBypassDomains(t *testing.T) {
	fakeHome := shortTempDir(t, "ygfd-")
	appExec, _ := createFakeAppBundle(t, fakeHome)
	sockPath := filepath.Join(fakeHome, "helper.sock")
	snapPath := filepath.Join(fakeHome, "proxy.json")

	fake := newFakeNetworkSetup(map[string]macServiceProxyState{
		"Wi-Fi": {},
	}, []string{"Wi-Fi"})

	var dnsFlushes atomic.Int32
	var rejectCaller atomic.Bool
	creds := peerCredentials{
		PID:      os.Getpid(),
		UID:      uint32(os.Getuid()),
		GID:      uint32(os.Getgid()),
		ExecPath: appExec,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := newHelperServer(ctx, helperOptions{
		SocketPath:        sockPath,
		ProxySnapshotPath: snapPath,
		PeerCreds:         func(*net.UnixConn) (peerCredentials, error) { return creds, nil },
		LookupHomeDir:     func(uint32) (string, error) { return fakeHome, nil },
		ValidateCaller: func(peerCredentials, string) error {
			if rejectCaller.Load() {
				return errors.New("denied")
			}
			return nil
		},
		ProcessAlive:    func(int) bool { return true },
		RunNetworkSetup: fake.run,
		FlushDNSCache:   func() { dnsFlushes.Add(1) },
	})

	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.serve(ctx) }()
	waitForSocket(t, sockPath)

	resp := sendHelperRequest(t, sockPath, helperRequest{Action: "flush-dns"})
	if !resp.OK {
		t.Fatalf("flush-dns failed: %+v", resp)
	}
	if dnsFlushes.Load() != 1 {
		t.Fatalf("expected 1 DNS flush, got %d", dnsFlushes.Load())
	}

	rejectCaller.Store(true)
	unauth := sendHelperRequest(t, sockPath, helperRequest{Action: "flush-dns"})
	if unauth.OK || !strings.Contains(unauth.Error, "unauthorized caller") {
		t.Fatalf("expected unauthorized flush-dns rejected, got: %+v", unauth)
	}
	if dnsFlushes.Load() != 1 {
		t.Fatalf("unauthorized flush-dns must not flush DNS, got %d", dnsFlushes.Load())
	}
	rejectCaller.Store(false)

	proxyResp := sendHelperRequest(t, sockPath, helperRequest{
		Action:    "set-system-proxy",
		HTTPPort:  7894,
		SOCKSPort: 7895,
	})
	if !proxyResp.OK {
		t.Fatalf("set-system-proxy failed: %+v", proxyResp)
	}
	bypass := fake.state("Wi-Fi").BypassDomains
	bypassSet := make(map[string]bool, len(bypass))
	for _, d := range bypass {
		bypassSet[d] = true
	}
	for _, want := range []string{"169.254.0.0/16", "::1", "fe80::/10", "fc00::/7"} {
		if !bypassSet[want] {
			t.Fatalf("BypassDomains missing %q: %v", want, bypass)
		}
	}

	cancel()
	if err := <-serveDone; err != nil {
		t.Fatalf("serve exited with error: %v", err)
	}
}

func TestHelperClearSystemProxySkipsDeletedServices(t *testing.T) {
	clashInitial := macServiceProxyState{
		Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		BypassDomains: []string{"127.0.0.1", "localhost"},
	}
	creds := peerCredentials{PID: 42424, ExecPath: "/Applications/YG VPN.app/Contents/MacOS/YG VPN"}

	t.Run("partial_deleted_service_skipped_and_remaining_restored", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		fake := newFakeNetworkSetup(map[string]macServiceProxyState{
			"Ethernet": clashInitial,
			"USB LAN":  {},
		}, []string{"Ethernet", "USB LAN"})
		snapPath := filepath.Join(t.TempDir(), "proxy.json")

		var queriedDeleted atomic.Bool
		srv := newHelperServer(ctx, helperOptions{
			ProxySnapshotPath: snapPath,
			ProcessAlive:      func(int) bool { return true },
			LoopbackPortAlive: func(port int) bool { return port == 7890 },
			FlushDNSCache:     func() {},
			RunNetworkSetup: func(args ...string) ([]byte, error) {
				if len(args) > 1 && args[1] == "USB LAN" {
					fake.mu.Lock()
					_, exists := fake.services["USB LAN"]
					fake.mu.Unlock()
					if !exists {
						queriedDeleted.Store(true)
						return nil, errors.New("USB LAN is not a recognized network service")
					}
				}
				return fake.run(args...)
			},
		})

		if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
			t.Fatalf("setSystemProxy failed: %v", err)
		}

		// Delete USB LAN before disconnecting.
		fake.mu.Lock()
		fake.order = []string{"Ethernet"}
		delete(fake.services, "USB LAN")
		fake.mu.Unlock()

		if err := srv.clearSystemProxy(); err != nil {
			t.Fatalf("clearSystemProxy should succeed when deleted service is skipped, got: %v", err)
		}
		if queriedDeleted.Load() {
			t.Fatal("clearSystemProxy should skip deleted service without querying it")
		}
		if got := fake.state("Ethernet"); !reflect.DeepEqual(got, clashInitial) {
			t.Fatalf("Ethernet not restored: got=%+v want=%+v", got, clashInitial)
		}
		if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
			t.Fatalf("expected snapshot removed after clear, err=%v", err)
		}
	})

	t.Run("all_services_deleted_clears_snapshot_without_error", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		fake := newFakeNetworkSetup(map[string]macServiceProxyState{
			"USB LAN": {},
		}, []string{"USB LAN"})
		snapPath := filepath.Join(t.TempDir(), "proxy.json")

		srv := newHelperServer(ctx, helperOptions{
			ProxySnapshotPath: snapPath,
			ProcessAlive:      func(int) bool { return true },
			RunNetworkSetup:   fake.run,
			FlushDNSCache:     func() {},
		})
		if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
			t.Fatalf("setSystemProxy failed: %v", err)
		}

		fake.mu.Lock()
		fake.order = nil
		delete(fake.services, "USB LAN")
		fake.mu.Unlock()

		if err := srv.clearSystemProxy(); err != nil {
			t.Fatalf("clearSystemProxy with all services deleted failed: %v", err)
		}
		if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
			t.Fatalf("expected snapshot removed when all services deleted, err=%v", err)
		}
	})
}

func TestRunMacNetworkSetupTimeout(t *testing.T) {
	origBin := macNetworkSetupBinary
	origTimeout := macNetworkSetupTimeout
	macNetworkSetupBinary = "/bin/sleep"
	macNetworkSetupTimeout = 80 * time.Millisecond
	t.Cleanup(func() {
		macNetworkSetupBinary = origBin
		macNetworkSetupTimeout = origTimeout
	})

	start := time.Now()
	_, err := runMacNetworkSetup("5")
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from hung networksetup, got: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("runMacNetworkSetup timeout took too long: %v", elapsed)
	}
}

func TestDefaultLoopbackPortAliveIPv6(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	defer ln.Close()

	if !defaultLoopbackPortAlive(port) {
		t.Fatalf("expected defaultLoopbackPortAlive(%d) = true for IPv6 listener", port)
	}
	_ = ln.Close()
	if defaultLoopbackPortAlive(port) {
		t.Fatalf("expected defaultLoopbackPortAlive(%d) = false after IPv6 listener closed", port)
	}
}

func TestHelperMihomoStatePersistenceAndOrphanReclaim(t *testing.T) {
	t.Run("persists_0600_and_clears_on_stop", func(t *testing.T) {
		fakeHome := shortTempDir(t, "ygms-")
		appExec, mihomoPath := createFakeAppBundle(t, fakeHome)
		workDir, configPath, controlSocket := createFakeAppSupport(t, fakeHome)
		sockPath := filepath.Join(fakeHome, "helper.sock")
		statePath := filepath.Join(fakeHome, "helper-mihomo.json")

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		creds := peerCredentials{
			PID:      os.Getpid(),
			UID:      uint32(os.Getuid()),
			GID:      uint32(os.Getgid()),
			ExecPath: appExec,
		}
		srv := newHelperServer(ctx, helperOptions{
			SocketPath:          sockPath,
			MihomoStatePath:     statePath,
			PeerCreds:           func(*net.UnixConn) (peerCredentials, error) { return creds, nil },
			LookupHomeDir:       func(uint32) (string, error) { return fakeHome, nil },
			ValidateCaller:      func(peerCredentials, string) error { return nil },
			ProcessAlive:        processAlive,
			WatchdogInterval:    50 * time.Millisecond,
			StopTimeout:         2 * time.Second,
			ControlReadyTimeout: 4 * time.Second,
			SkipChown:           true,
		})
		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.serve(ctx) }()
		waitForSocket(t, sockPath)

		startResp := sendHelperRequest(t, sockPath, helperRequest{
			Action:        "start",
			MihomoPath:    mihomoPath,
			WorkDir:       workDir,
			ConfigPath:    configPath,
			ControlSocket: controlSocket,
			OwnerPid:      os.Getpid(),
		})
		if !startResp.OK || !startResp.Running || startResp.PID <= 0 {
			t.Fatalf("start failed: %+v", startResp)
		}

		fi, err := os.Lstat(statePath)
		if err != nil {
			t.Fatalf("expected mihomo state file at %s: %v", statePath, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("state file mode = %o, want 0600", fi.Mode().Perm())
		}
		st, ok := loadMihomoStateFile(statePath)
		if !ok || st.PID != startResp.PID || st.ControlSocket == "" || st.StartedAtUnix <= 0 {
			t.Fatalf("unexpected persisted mihomo state: ok=%v st=%+v", ok, st)
		}

		stopResp := sendHelperRequest(t, sockPath, helperRequest{Action: "stop"})
		if !stopResp.OK || stopResp.Running {
			t.Fatalf("stop failed: %+v", stopResp)
		}
		if _, err := os.Stat(statePath); !os.IsNotExist(err) {
			t.Fatalf("expected mihomo state file removed on stop, err=%v", err)
		}

		cancel()
		if err := <-serveDone; err != nil {
			t.Fatalf("serve exited with error: %v", err)
		}
	})

	t.Run("reclaims_orphan_process_and_socket_on_startup", func(t *testing.T) {
		fakeHome := shortTempDir(t, "ygor-")
		_, mihomoPath := createFakeAppBundle(t, fakeHome)
		workDir, configPath, controlSocket := createFakeAppSupport(t, fakeHome)
		sockPath := filepath.Join(fakeHome, "helper.sock")
		statePath := filepath.Join(fakeHome, "helper-mihomo.json")

		orphanCmd := exec.Command(mihomoPath, "-d", workDir, "-f", configPath, "-ext-ctl-unix", controlSocket)
		if err := orphanCmd.Start(); err != nil {
			t.Fatalf("start orphan mock yg-mihomo: %v", err)
		}
		orphanPID := orphanCmd.Process.Pid
		orphanReaped := make(chan struct{})
		go func() {
			_ = orphanCmd.Wait()
			close(orphanReaped)
		}()
		t.Cleanup(func() {
			if processAlive(orphanPID) {
				_ = syscall.Kill(orphanPID, syscall.SIGKILL)
			}
			select {
			case <-orphanReaped:
			case <-time.After(time.Second):
			}
		})
		waitForSocket(t, controlSocket)

		execPath, err := procPIDPath(orphanPID)
		if err != nil {
			execPath = mihomoPath
		}
		var startSec, startUsec int64
		if platformProcessStartTime != nil {
			if sec, usec, ok := platformProcessStartTime(orphanPID); ok {
				startSec, startUsec = sec, usec
			}
		}
		raw, err := json.Marshal(persistedMihomoState{
			Version:       1,
			PID:           orphanPID,
			MihomoPath:    mihomoPath,
			ExecPath:      execPath,
			StartedAtUnix: time.Now().Unix(),
			StartTimeSec:  startSec,
			StartTimeUsec: startUsec,
			WorkDir:       workDir,
			ConfigPath:    configPath,
			ControlSocket: controlSocket,
		})
		if err != nil {
			t.Fatalf("marshal orphan state: %v", err)
		}
		if err := os.WriteFile(statePath, raw, 0o600); err != nil {
			t.Fatalf("write orphan state: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		srv := newHelperServer(ctx, helperOptions{
			SocketPath:      sockPath,
			MihomoStatePath: statePath,
			ProcessExecPath: procPIDPath,
			StopTimeout:     2 * time.Second,
			SkipChown:       true,
		})
		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.serve(ctx) }()
		waitForSocket(t, sockPath)

		select {
		case <-orphanReaped:
		case <-time.After(2 * time.Second):
			t.Fatalf("orphan yg-mihomo PID %d was not reclaimed on helper startup", orphanPID)
		}
		if _, err := os.Lstat(controlSocket); !os.IsNotExist(err) {
			t.Fatalf("expected orphan control socket removed, err=%v", err)
		}
		if _, err := os.Stat(statePath); !os.IsNotExist(err) {
			t.Fatalf("expected mihomo state file removed after reclaim, err=%v", err)
		}

		cancel()
		if err := <-serveDone; err != nil {
			t.Fatalf("serve exited with error: %v", err)
		}
	})

	t.Run("skips_kill_on_pid_reuse_mismatch", func(t *testing.T) {
		dir := shortTempDir(t, "ygpr-")
		statePath := filepath.Join(dir, "helper-mihomo.json")

		otherCmd := exec.Command("/bin/sleep", "30")
		if err := otherCmd.Start(); err != nil {
			t.Fatalf("start unrelated sleep: %v", err)
		}
		otherPID := otherCmd.Process.Pid
		t.Cleanup(func() {
			if otherCmd.Process != nil {
				_ = otherCmd.Process.Kill()
				_ = otherCmd.Wait()
			}
		})

		raw, err := json.Marshal(persistedMihomoState{
			Version:       1,
			PID:           otherPID,
			MihomoPath:    "/Applications/YG VPN.app/Contents/MacOS/yg-mihomo",
			ExecPath:      "/Applications/YG VPN.app/Contents/MacOS/yg-mihomo",
			StartedAtUnix: time.Now().Unix(),
			StartTimeSec:  1,
			StartTimeUsec: 1,
		})
		if err != nil {
			t.Fatalf("marshal state: %v", err)
		}
		if err := os.WriteFile(statePath, raw, 0o600); err != nil {
			t.Fatalf("write state: %v", err)
		}

		var signaled atomic.Bool
		srv := newHelperServer(context.Background(), helperOptions{
			MihomoStatePath: statePath,
			ProcessAlive:    processAlive,
			ProcessExecPath: procPIDPath,
			SignalProcess: func(int, syscall.Signal) error {
				signaled.Store(true)
				return nil
			},
		})
		srv.reclaimPersistedMihomo()

		if signaled.Load() {
			t.Fatal("reclaimPersistedMihomo must NOT signal a reused/unrelated PID")
		}
		if !processAlive(otherPID) {
			t.Fatal("unrelated process was unexpectedly terminated")
		}
		if _, err := os.Stat(statePath); !os.IsNotExist(err) {
			t.Fatalf("expected stale state file removed, err=%v", err)
		}
	})

	t.Run("removes_orphan_control_socket_even_when_process_already_dead", func(t *testing.T) {
		dir := shortTempDir(t, "ygos-")
		statePath := filepath.Join(dir, "helper-mihomo.json")
		orphanSock := filepath.Join(dir, "c.sock")

		ln, err := net.Listen("unix", orphanSock)
		if err != nil {
			t.Fatalf("listen orphan unix socket: %v", err)
		}
		ln.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = ln.Close()
		if fi, err := os.Lstat(orphanSock); err != nil || fi.Mode()&os.ModeSocket == 0 {
			t.Fatalf("expected orphan socket file on disk, err=%v", err)
		}

		deadCmd := exec.Command("/usr/bin/true")
		if err := deadCmd.Run(); err != nil {
			t.Fatalf("run /usr/bin/true: %v", err)
		}
		raw, err := json.Marshal(persistedMihomoState{
			Version:       1,
			PID:           deadCmd.Process.Pid,
			MihomoPath:    "/Applications/YG VPN.app/Contents/MacOS/yg-mihomo",
			ExecPath:      "/Applications/YG VPN.app/Contents/MacOS/yg-mihomo",
			StartedAtUnix: time.Now().Unix(),
			ControlSocket: orphanSock,
		})
		if err != nil {
			t.Fatalf("marshal state: %v", err)
		}
		if err := os.WriteFile(statePath, raw, 0o600); err != nil {
			t.Fatalf("write state: %v", err)
		}

		srv := newHelperServer(context.Background(), helperOptions{
			MihomoStatePath: statePath,
			ProcessAlive:    processAlive,
			SkipChown:       true,
		})
		srv.reclaimPersistedMihomo()

		if _, err := os.Lstat(orphanSock); !os.IsNotExist(err) {
			t.Fatalf("expected orphan socket %s removed, err=%v", orphanSock, err)
		}
		if _, err := os.Stat(statePath); !os.IsNotExist(err) {
			t.Fatalf("expected state file removed, err=%v", err)
		}
	})
}

func TestSCPreferencesReadAllProxiesReadOnly(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("SCPreferences read test requires macOS")
	}
	snaps, err := scPrefReadAllProxies()
	if errors.Is(err, errSCPreferencesUnavailable) {
		t.Skip("SCPreferences unavailable (built without cgo)")
	}
	if err != nil {
		t.Fatalf("scPrefReadAllProxies failed: %v", err)
	}
	for _, svc := range snaps {
		if strings.TrimSpace(svc.Name) == "" {
			t.Fatalf("expected non-empty service name in snapshot: %+v", svc)
		}
		for _, ep := range []macProxyEndpoint{svc.State.Web, svc.State.SecureWeb, svc.State.SOCKS} {
			if ep.Port < 0 || ep.Port > 65535 {
				t.Fatalf("service %q returned out-of-range port: %+v", svc.Name, ep)
			}
		}
	}
	// Repeat read to confirm zero memory/CF handle corruption across calls.
	if _, err := scPrefReadAllProxies(); err != nil {
		t.Fatalf("second scPrefReadAllProxies call failed: %v", err)
	}
}

type fakeSCPrefBackend struct {
	mu          sync.Mutex
	order       []string
	services    map[string]*scPrefServiceSnapshot
	readCalls   int
	applyCalls  int
	lastUpdates []scPrefServiceUpdate
	readErr     error
	applyErr    error
}

func newFakeSCPrefBackend(initial []scPrefServiceSnapshot) *fakeSCPrefBackend {
	b := &fakeSCPrefBackend{
		order:    make([]string, 0, len(initial)),
		services: make(map[string]*scPrefServiceSnapshot, len(initial)),
	}
	for _, item := range initial {
		cp := item
		if len(item.State.BypassDomains) > 0 {
			cp.State.BypassDomains = append([]string(nil), item.State.BypassDomains...)
		}
		b.order = append(b.order, item.Name)
		b.services[item.Name] = &cp
	}
	return b
}

func (b *fakeSCPrefBackend) state(name string) macServiceProxyState {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.services[name].State
	if len(st.BypassDomains) > 0 {
		st.BypassDomains = append([]string(nil), st.BypassDomains...)
	}
	return st
}

func (b *fakeSCPrefBackend) read() ([]scPrefServiceSnapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.readCalls++
	if b.readErr != nil {
		return nil, b.readErr
	}
	out := make([]scPrefServiceSnapshot, 0, len(b.order))
	for _, name := range b.order {
		item, ok := b.services[name]
		if !ok {
			continue
		}
		cp := *item
		if len(item.State.BypassDomains) > 0 {
			cp.State.BypassDomains = append([]string(nil), item.State.BypassDomains...)
		}
		out = append(out, cp)
	}
	return out, nil
}

func applyFakeEndpointPatch(dst *macProxyEndpoint, patch *scPrefEndpointPatch) {
	if patch == nil {
		return
	}
	if patch.SetServer {
		dst.Server = patch.Server
		dst.Port = patch.Port
	}
	if patch.SetEnable {
		dst.Enabled = patch.Enabled
	}
}

func (b *fakeSCPrefBackend) apply(updates []scPrefServiceUpdate) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.applyCalls++
	b.lastUpdates = append([]scPrefServiceUpdate(nil), updates...)
	if b.applyErr != nil {
		return b.applyErr
	}
	for _, upd := range updates {
		item, ok := b.services[upd.Service]
		if !ok {
			// Deleted services are skipped automatically in SCPreferences batch apply.
			continue
		}
		applyFakeEndpointPatch(&item.State.Web, upd.Web)
		applyFakeEndpointPatch(&item.State.SecureWeb, upd.SecureWeb)
		applyFakeEndpointPatch(&item.State.SOCKS, upd.SOCKS)
		if upd.SetAutoProxyURL {
			item.State.AutoProxyURL = upd.AutoProxyURL
		}
		if upd.SetAutoProxyOn {
			item.State.AutoProxyEnabled = upd.AutoProxyOn
		}
		if upd.SetAutoDiscovery {
			item.State.AutoDiscoveryOn = upd.AutoDiscoveryOn
		}
		if upd.SetBypassDomains {
			if len(upd.BypassDomains) == 0 {
				item.State.BypassDomains = nil
			} else {
				item.State.BypassDomains = append([]string(nil), upd.BypassDomains...)
			}
		}
	}
	return nil
}

func TestHelperSystemProxySCPreferencesSingleTxAndProtections(t *testing.T) {
	creds := peerCredentials{PID: 51515, ExecPath: "/Applications/YG VPN.app/Contents/MacOS/YG VPN"}

	t.Run("single_tx_set_diff_skip_and_restore_clash", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		clashInitial := macServiceProxyState{
			Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
			SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
			SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
			BypassDomains: []string{"127.0.0.1", "localhost", "*.crashlytics.com", "<local>"},
		}
		wifiInitial := macServiceProxyState{
			AutoProxyEnabled: true,
			AutoProxyURL:     "http://127.0.0.1:7890/pac",
			AutoDiscoveryOn:  true,
		}
		disabledInitial := macServiceProxyState{
			Web: macProxyEndpoint{Enabled: true, Server: "10.0.0.2", Port: 8080},
		}
		vpnInitial := macServiceProxyState{
			Web: macProxyEndpoint{Enabled: true, Server: "10.0.0.3", Port: 8081},
		}
		bridgeInitial := macServiceProxyState{
			Web: macProxyEndpoint{Enabled: true, Server: "10.0.0.4", Port: 8082},
		}

		sc := newFakeSCPrefBackend([]scPrefServiceSnapshot{
			{Name: "Ethernet", Enabled: true, State: clashInitial},
			{Name: "Wi-Fi", Enabled: true, State: wifiInitial},
			{Name: "Disabled USB", Enabled: false, State: disabledInitial},
			{Name: "Corp VPN", Enabled: true, State: vpnInitial},
			{Name: "Thunderbolt Bridge", Enabled: true, State: bridgeInitial},
		})
		snapPath := filepath.Join(t.TempDir(), "scpref-proxy.json")
		var dnsFlushes atomic.Int32
		srv := newHelperServer(ctx, helperOptions{
			ProxySnapshotPath: snapPath,
			ProcessAlive:      func(int) bool { return true },
			LoopbackPortAlive: func(port int) bool { return port == 7890 },
			FlushDNSCache:     func() { dnsFlushes.Add(1) },
			SCPrefRead:        sc.read,
			SCPrefApply:       sc.apply,
			RunNetworkSetup: func(args ...string) ([]byte, error) {
				t.Fatalf("unexpected networksetup fallback call: %v", args)
				return nil, nil
			},
		})

		// Empty clear must be a strict no-op.
		if err := srv.clearSystemProxy(); err != nil {
			t.Fatalf("empty clearSystemProxy failed: %v", err)
		}
		if sc.readCalls != 0 || sc.applyCalls != 0 || dnsFlushes.Load() != 0 {
			t.Fatalf("empty clear touched backend: reads=%d applies=%d flushes=%d", sc.readCalls, sc.applyCalls, dnsFlushes.Load())
		}

		// Single-transaction set across both active services.
		if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
			t.Fatalf("setSystemProxy 7894 failed: %v", err)
		}
		if sc.readCalls != 1 || sc.applyCalls != 1 || len(sc.lastUpdates) != 2 {
			t.Fatalf("expected 1 read & 1 batch apply of 2 services, got reads=%d applies=%d updates=%d",
				sc.readCalls, sc.applyCalls, len(sc.lastUpdates))
		}
		if got := sc.state("Ethernet").Web; got != (macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7894}) {
			t.Fatalf("Ethernet web not set to 7894: %+v", got)
		}
		if got := sc.state("Wi-Fi"); got.AutoProxyEnabled || got.AutoProxyURL != wifiInitial.AutoProxyURL || got.AutoDiscoveryOn {
			t.Fatalf("Wi-Fi PAC URL should be preserved while disabled: %+v", got)
		}
		if !reflect.DeepEqual(sc.state("Disabled USB"), disabledInitial) ||
			!reflect.DeepEqual(sc.state("Corp VPN"), vpnInitial) ||
			!reflect.DeepEqual(sc.state("Thunderbolt Bridge"), bridgeInitial) {
			t.Fatal("disabled/VPN/bridge services must not be modified")
		}

		// Repeating same ports must diff-skip with zero SCPreferences writes.
		if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
			t.Fatalf("repeat setSystemProxy 7894 failed: %v", err)
		}
		if sc.applyCalls != 1 {
			t.Fatalf("expected repeat setSystemProxy to issue 0 extra applies, got %d", sc.applyCalls)
		}

		// Updating ports must preserve original Clash 7890 & Wi-Fi PAC snapshot.
		if err := srv.setSystemProxy(7895, 7896, creds); err != nil {
			t.Fatalf("setSystemProxy 7895/7896 failed: %v", err)
		}
		if sc.applyCalls != 2 {
			t.Fatalf("expected 2 total applies after port update, got %d", sc.applyCalls)
		}

		// Single-transaction restore.
		if err := srv.clearSystemProxy(); err != nil {
			t.Fatalf("clearSystemProxy failed: %v", err)
		}
		if sc.applyCalls != 3 {
			t.Fatalf("expected 1 single-tx apply for clear, got total applies=%d", sc.applyCalls)
		}
		if got := sc.state("Ethernet"); !reflect.DeepEqual(got, clashInitial) {
			t.Fatalf("Ethernet not restored to Clash:\n got=%+v\nwant=%+v", got, clashInitial)
		}
		if got := sc.state("Wi-Fi"); !reflect.DeepEqual(got, wifiInitial) {
			t.Fatalf("Wi-Fi not restored to original PAC:\n got=%+v\nwant=%+v", got, wifiInitial)
		}
		if dnsFlushes.Load() != 1 {
			t.Fatalf("expected 1 DNS flush, got %d", dnsFlushes.Load())
		}
		if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
			t.Fatalf("expected snapshot file removed after clear, err=%v", err)
		}
	})

	t.Run("partial_takeover_and_dead_loopback_protection", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		clashInitial := macServiceProxyState{
			Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
			SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
			SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
			BypassDomains: []string{"127.0.0.1", "localhost"},
		}
		sc := newFakeSCPrefBackend([]scPrefServiceSnapshot{
			{Name: "Ethernet", Enabled: true, State: clashInitial},
		})
		var clashAlive atomic.Bool
		clashAlive.Store(true)

		srv := newHelperServer(ctx, helperOptions{
			ProcessAlive:      func(int) bool { return true },
			LoopbackPortAlive: func(port int) bool { return port == 7890 && clashAlive.Load() },
			FlushDNSCache:     func() {},
			SCPrefRead:        sc.read,
			SCPrefApply:       sc.apply,
			RunNetworkSetup: func(args ...string) ([]byte, error) {
				t.Fatalf("unexpected networksetup fallback: %v", args)
				return nil, nil
			},
		})
		if err := srv.setSystemProxy(7894, 7895, creds); err != nil {
			t.Fatalf("setSystemProxy failed: %v", err)
		}

		// Third party takes over ONLY HTTP and updates BypassDomains while original 7890 dies.
		sc.mu.Lock()
		sc.services["Ethernet"].State.Web = macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 9090}
		sc.services["Ethernet"].State.BypassDomains = []string{"custom.thirdparty.local"}
		sc.mu.Unlock()
		clashAlive.Store(false)

		if err := srv.clearSystemProxy(); err != nil {
			t.Fatalf("clearSystemProxy failed: %v", err)
		}
		got := sc.state("Ethernet")
		if got.Web != (macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 9090}) {
			t.Fatalf("third-party HTTP takeover was clobbered: %+v", got.Web)
		}
		if got.SecureWeb.Enabled || got.SOCKS.Enabled {
			t.Fatalf("YG-owned schemes with dead original loopback must be forced off: %+v", got)
		}
		if !reflect.DeepEqual(got.BypassDomains, []string{"custom.thirdparty.local"}) {
			t.Fatalf("third-party BypassDomains must not be overwritten during partial takeover: %v", got.BypassDomains)
		}
	})

	t.Run("skips_deleted_services_and_cleans_disabled_service", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		ethInitial := macServiceProxyState{
			Web:       macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
			SecureWeb: macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
			SOCKS:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
		}
		sc := newFakeSCPrefBackend([]scPrefServiceSnapshot{
			{Name: "Ethernet", Enabled: true, State: ethInitial},
			{Name: "USB LAN", Enabled: true, State: macServiceProxyState{}},
			{Name: "Thunderbolt Ethernet", Enabled: true, State: macServiceProxyState{}},
		})
		snapPath := filepath.Join(t.TempDir(), "scpref-deleted.json")
		srv := newHelperServer(ctx, helperOptions{
			ProxySnapshotPath: snapPath,
			ProcessAlive:      func(int) bool { return true },
			LoopbackPortAlive: func(port int) bool { return port == 7890 },
			FlushDNSCache:     func() {},
			SCPrefRead:        sc.read,
			SCPrefApply:       sc.apply,
			RunNetworkSetup: func(args ...string) ([]byte, error) {
				t.Fatalf("unexpected networksetup fallback: %v", args)
				return nil, nil
			},
		})
		if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
			t.Fatalf("setSystemProxy failed: %v", err)
		}

		// Delete USB LAN and disable Thunderbolt Ethernet before disconnecting.
		sc.mu.Lock()
		delete(sc.services, "USB LAN")
		sc.order = []string{"Ethernet", "Thunderbolt Ethernet"}
		sc.services["Thunderbolt Ethernet"].Enabled = false
		sc.mu.Unlock()

		if err := srv.clearSystemProxy(); err != nil {
			t.Fatalf("clearSystemProxy failed: %v", err)
		}
		if got := sc.state("Ethernet"); !reflect.DeepEqual(got, ethInitial) {
			t.Fatalf("Ethernet not restored: got=%+v want=%+v", got, ethInitial)
		}
		if got := sc.state("Thunderbolt Ethernet"); got.Web.Enabled || got.SecureWeb.Enabled || got.SOCKS.Enabled {
			t.Fatalf("disabled Thunderbolt Ethernet still had YG proxy enabled: %+v", got)
		}
		if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
			t.Fatalf("expected snapshot removed after clear, err=%v", err)
		}
	})

	t.Run("fallback_to_networksetup_when_scpref_unavailable_or_fails", func(t *testing.T) {
		cases := []struct {
			name     string
			readErr  error
			applyErr error
		}{
			{
				name:    "scpref_unavailable",
				readErr: errSCPreferencesUnavailable,
			},
			{
				name:     "scpref_apply_permission_denied",
				applyErr: errors.New("SCPreferencesLock failed: Permission denied"),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()

				clashInitial := macServiceProxyState{
					Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
					SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
					SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
					BypassDomains: []string{"127.0.0.1", "localhost"},
				}
				fakeNS := newFakeNetworkSetup(map[string]macServiceProxyState{
					"Wi-Fi": clashInitial,
				}, []string{"Wi-Fi"})
				sc := newFakeSCPrefBackend([]scPrefServiceSnapshot{
					{Name: "Wi-Fi", Enabled: true, State: clashInitial},
				})
				sc.readErr = tc.readErr
				sc.applyErr = tc.applyErr

				snapPath := filepath.Join(t.TempDir(), "fallback-proxy.json")
				var dnsFlushes atomic.Int32
				srv := newHelperServer(ctx, helperOptions{
					ProxySnapshotPath: snapPath,
					ProcessAlive:      func(int) bool { return true },
					LoopbackPortAlive: func(port int) bool { return port == 7890 },
					FlushDNSCache:     func() { dnsFlushes.Add(1) },
					SCPrefRead:        sc.read,
					SCPrefApply:       sc.apply,
					RunNetworkSetup:   fakeNS.run,
				})

				if err := srv.setSystemProxy(7894, 7894, creds); err != nil {
					t.Fatalf("setSystemProxy fallback failed: %v", err)
				}
				if fakeNS.calls == 0 {
					t.Fatal("expected networksetup fallback to be invoked on SCPreferences failure")
				}
				if got := fakeNS.state("Wi-Fi").Web; got != (macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7894}) {
					t.Fatalf("fallback setSystemProxy did not update Wi-Fi: %+v", got)
				}

				// Mirror YG live state into SCPreferences mock so clear's read sees YG ownership
				// before its apply fails (for the applyErr case).
				sc.mu.Lock()
				sc.services["Wi-Fi"].State = fakeNS.state("Wi-Fi")
				sc.mu.Unlock()

				if err := srv.clearSystemProxy(); err != nil {
					t.Fatalf("clearSystemProxy fallback failed: %v", err)
				}
				if got := fakeNS.state("Wi-Fi"); !reflect.DeepEqual(got, clashInitial) {
					t.Fatalf("fallback clearSystemProxy did not restore Wi-Fi:\n got=%+v\nwant=%+v", got, clashInitial)
				}
				if dnsFlushes.Load() != 1 {
					t.Fatalf("expected 1 DNS flush on fallback clear, got %d", dnsFlushes.Load())
				}
				if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
					t.Fatalf("expected snapshot file removed after fallback clear, err=%v", err)
				}
			})
		}
	})
}
