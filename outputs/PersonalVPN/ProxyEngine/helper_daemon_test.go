package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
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
	if !pingResp.OK || pingResp.Version != "1" || pingResp.Running || pingResp.PID != 0 {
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
