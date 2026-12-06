package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	helperDefaultSocketPath = "/var/run/com.winjay.personalvpn.helper.sock"
	helperProtocolVersion   = "1"
	helperInstalledAppExec  = "/Applications/YG VPN.app/Contents/MacOS/YG VPN"
	helperAppExecSuffix     = "/YG VPN.app/Contents/MacOS/YG VPN"
	helperMihomoSuffix      = "/YG VPN.app/Contents/MacOS/yg-mihomo"
	helperMaxRequestBytes   = 64 << 10
	helperMaxUnixPathBytes  = 103
	helperConnReadTimeout   = 5 * time.Second
	helperConnWriteTimeout  = 5 * time.Second
)

type peerCredentials struct {
	PID      int
	UID      uint32
	GID      uint32
	ExecPath string
}

type helperRequest struct {
	Action        string `json:"action"`
	MihomoPath    string `json:"mihomoPath,omitempty"`
	WorkDir       string `json:"workDir,omitempty"`
	ConfigPath    string `json:"configPath,omitempty"`
	ControlSocket string `json:"controlSocket,omitempty"`
	OwnerPid      int    `json:"ownerPid,omitempty"`
	HTTPPort      int    `json:"httpPort,omitempty"`
	SOCKSPort     int    `json:"socksPort,omitempty"`
}

type helperResponse struct {
	OK         bool   `json:"ok"`
	Version    string `json:"version,omitempty"`
	Running    bool   `json:"running"`
	PID        int    `json:"pid"`
	ConfigPath string `json:"configPath,omitempty"`
	OwnerPid   int    `json:"ownerPid,omitempty"`
	Error      string `json:"error,omitempty"`
}

type helperOptions struct {
	SocketPath          string
	PeerCreds           func(*net.UnixConn) (peerCredentials, error)
	LookupHomeDir       func(uid uint32) (string, error)
	ValidateCaller      func(creds peerCredentials, callerHome string) error
	ProcessAlive        func(pid int) bool
	ProcessExecPath     func(pid int) (string, error)
	WatchdogInterval    time.Duration
	StopTimeout         time.Duration
	ControlReadyTimeout time.Duration
	SkipChown           bool
}

type managedMihomo struct {
	gen           uint64
	cmd           *exec.Cmd
	pid           int
	configPath    string
	controlSocket string
	ownerPid      int
	ownerExecPath string
	done          chan struct{}
	stopWatchdog  context.CancelFunc
}

type helperServer struct {
	opts      helperOptions
	daemonCtx context.Context

	opMu          sync.Mutex
	stateMu       sync.RWMutex
	nextGen       uint64
	current       *managedMihomo
	proxyServices []string
}

type validatedStartPaths struct {
	mihomoPath    string
	workDir       string
	configPath    string
	controlSocket string
	callerHome    string
	ownerPid      int
	ownerExecPath string
}

type tailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		return len(p), nil
	}
	if len(p) >= b.max {
		b.buf = append(b.buf[:0], p[len(p)-b.max:]...)
		return len(p), nil
	}
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.max {
		b.buf = append([]byte(nil), b.buf[len(b.buf)-b.max:]...)
	}
	return len(p), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(bytes.TrimSpace(b.buf)))
}

func defaultHelperOptions() helperOptions {
	return helperOptions{
		SocketPath:          helperDefaultSocketPath,
		PeerCreds:           peerCredentialsFromConn,
		LookupHomeDir:       lookupUserHomeDir,
		ValidateCaller:      validateCallerApp,
		ProcessAlive:        processAlive,
		ProcessExecPath:     procPIDPath,
		WatchdogInterval:    time.Second,
		StopTimeout:         5 * time.Second,
		ControlReadyTimeout: 5 * time.Second,
	}
}

func runHelperDaemon(ctx context.Context) error {
	srv := newHelperServer(ctx, defaultHelperOptions())
	return srv.serve(ctx)
}

func newHelperServer(ctx context.Context, opts helperOptions) *helperServer {
	def := defaultHelperOptions()
	if opts.SocketPath == "" {
		opts.SocketPath = def.SocketPath
	}
	if opts.PeerCreds == nil {
		opts.PeerCreds = def.PeerCreds
	}
	if opts.LookupHomeDir == nil {
		opts.LookupHomeDir = def.LookupHomeDir
	}
	if opts.ValidateCaller == nil {
		opts.ValidateCaller = def.ValidateCaller
	}
	if opts.ProcessAlive == nil {
		opts.ProcessAlive = def.ProcessAlive
	}
	if opts.WatchdogInterval <= 0 {
		opts.WatchdogInterval = def.WatchdogInterval
	}
	if opts.StopTimeout <= 0 {
		opts.StopTimeout = def.StopTimeout
	}
	if opts.ControlReadyTimeout <= 0 {
		opts.ControlReadyTimeout = def.ControlReadyTimeout
	}
	return &helperServer{
		opts:      opts,
		daemonCtx: ctx,
	}
}

func (s *helperServer) serve(ctx context.Context) error {
	if len(s.opts.SocketPath) == 0 || len(s.opts.SocketPath) > helperMaxUnixPathBytes {
		return errors.New("invalid helper socket path")
	}
	if err := removeStaleSocket(s.opts.SocketPath); err != nil {
		return err
	}
	ln, err := net.Listen("unix", s.opts.SocketPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(s.opts.SocketPath, 0o666); err != nil {
		ln.Close()
		_ = removeStaleSocket(s.opts.SocketPath)
		return err
	}
	defer func() {
		ln.Close()
		s.stopCurrent()
		s.clearSystemProxy()
		_ = removeStaleSocket(s.opts.SocketPath)
	}()

	var wg sync.WaitGroup
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			continue
		}
		uconn, ok := conn.(*net.UnixConn)
		if !ok {
			conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handleConn(uconn)
		}()
	}
}

func (s *helperServer) handleConn(conn *net.UnixConn) {
	defer conn.Close()

	creds, err := s.opts.PeerCreds(conn)
	if err != nil {
		s.writeResponse(conn, helperResponse{OK: false, Error: "unauthorized peer: " + err.Error()})
		return
	}
	callerHome, err := s.opts.LookupHomeDir(creds.UID)
	if err != nil {
		s.writeResponse(conn, helperResponse{OK: false, Error: "cannot resolve caller home directory"})
		return
	}
	if err := s.opts.ValidateCaller(creds, callerHome); err != nil {
		s.writeResponse(conn, helperResponse{OK: false, Error: "unauthorized caller: " + err.Error()})
		return
	}

	reader := bufio.NewReaderSize(io.LimitReader(conn, helperMaxRequestBytes+1), 4096)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(helperConnReadTimeout))
		line, err := reader.ReadBytes('\n')
		if err != nil && !(errors.Is(err, io.EOF) && len(bytes.TrimSpace(line)) > 0) {
			return
		}
		if len(line) > helperMaxRequestBytes {
			s.writeResponse(conn, s.errorResponse("request exceeds size limit"))
			return
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			if errors.Is(err, io.EOF) {
				return
			}
			continue
		}
		var req helperRequest
		if jerr := json.Unmarshal(trimmed, &req); jerr != nil {
			s.writeResponse(conn, s.errorResponse("invalid JSON request"))
			return
		}
		resp := s.dispatch(req, creds, callerHome)
		if !s.writeResponse(conn, resp) {
			return
		}
		if errors.Is(err, io.EOF) {
			return
		}
	}
}

func (s *helperServer) writeResponse(conn net.Conn, resp helperResponse) bool {
	payload, err := json.Marshal(resp)
	if err != nil {
		return false
	}
	payload = append(payload, '\n')
	_ = conn.SetWriteDeadline(time.Now().Add(helperConnWriteTimeout))
	_, err = conn.Write(payload)
	return err == nil
}

func (s *helperServer) snapshotState() (running bool, pid int, configPath string, ownerPid int) {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	if s.current == nil {
		return false, 0, "", 0
	}
	return true, s.current.pid, s.current.configPath, s.current.ownerPid
}

func (s *helperServer) errorResponse(msg string) helperResponse {
	running, pid, _, _ := s.snapshotState()
	return helperResponse{
		OK:      false,
		Running: running,
		PID:     pid,
		Error:   msg,
	}
}

func (s *helperServer) dispatch(req helperRequest, creds peerCredentials, callerHome string) helperResponse {
	switch req.Action {
	case "ping":
		running, pid, _, _ := s.snapshotState()
		return helperResponse{
			OK:      true,
			Version: helperProtocolVersion,
			Running: running,
			PID:     pid,
		}
	case "status":
		running, pid, cfg, owner := s.snapshotState()
		return helperResponse{
			OK:         true,
			Running:    running,
			PID:        pid,
			ConfigPath: cfg,
			OwnerPid:   owner,
		}
	case "start":
		return s.handleStart(req, creds, callerHome)
	case "stop":
		s.stopCurrent()
		return helperResponse{
			OK:      true,
			Running: false,
			PID:     0,
		}
	case "set-system-proxy":
		if err := s.setSystemProxy(req.HTTPPort, req.SOCKSPort); err != nil {
			return s.errorResponse(err.Error())
		}
		running, pid, _, _ := s.snapshotState()
		return helperResponse{
			OK:      true,
			Running: running,
			PID:     pid,
		}
	case "clear-system-proxy":
		if err := s.clearSystemProxy(); err != nil {
			return s.errorResponse(err.Error())
		}
		running, pid, _, _ := s.snapshotState()
		return helperResponse{
			OK:      true,
			Running: running,
			PID:     pid,
		}
	default:
		return s.errorResponse("unknown action")
	}
}

func (s *helperServer) handleStart(req helperRequest, creds peerCredentials, callerHome string) helperResponse {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	paths, err := validateStartPaths(req, creds, callerHome)
	if err != nil {
		return s.errorResponse(err.Error())
	}

	s.stopCurrentLocked()

	if err := removeStaleSocket(paths.controlSocket); err != nil {
		return s.errorResponse("cannot clean previous control socket: " + err.Error())
	}

	cmd := exec.Command(paths.mihomoPath, "-d", paths.workDir, "-f", paths.configPath, "-ext-ctl-unix", paths.controlSocket)
	cmd.Env = []string{
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
		"HOME=" + paths.callerHome,
		"LC_ALL=C",
	}
	logs := &tailBuffer{max: 4096}
	cmd.Stdout = logs
	cmd.Stderr = logs

	if err := cmd.Start(); err != nil {
		return s.errorResponse("failed to start yg-mihomo: " + err.Error())
	}

	done := make(chan struct{})
	s.stateMu.Lock()
	s.nextGen++
	gen := s.nextGen
	s.stateMu.Unlock()

	watchCtx, stopWatchdog := context.WithCancel(s.daemonCtx)
	proc := &managedMihomo{
		gen:           gen,
		cmd:           cmd,
		pid:           cmd.Process.Pid,
		configPath:    paths.configPath,
		controlSocket: paths.controlSocket,
		ownerPid:      paths.ownerPid,
		ownerExecPath: paths.ownerExecPath,
		done:          done,
		stopWatchdog:  stopWatchdog,
	}

	go func() {
		_ = cmd.Wait()
		close(done)
		stopWatchdog()
		s.stateMu.Lock()
		if s.current != nil && s.current.gen == gen {
			s.current = nil
		}
		s.stateMu.Unlock()
		_ = removeStaleSocket(paths.controlSocket)
	}()

	if err := s.waitAndSecureControlSocket(proc, creds); err != nil {
		s.terminateProcess(proc)
		detail := logs.String()
		if detail != "" {
			return s.errorResponse(fmt.Sprintf("%s (%s)", err.Error(), detail))
		}
		return s.errorResponse(err.Error())
	}

	s.stateMu.Lock()
	s.current = proc
	s.stateMu.Unlock()

	go s.watchOwner(watchCtx, proc)

	return helperResponse{
		OK:         true,
		Running:    true,
		PID:        proc.pid,
		ConfigPath: proc.configPath,
		OwnerPid:   proc.ownerPid,
	}
}

func (s *helperServer) waitAndSecureControlSocket(proc *managedMihomo, creds peerCredentials) error {
	deadline := time.NewTimer(s.opts.ControlReadyTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(30 * time.Millisecond)
	defer ticker.Stop()

	for {
		fi, err := os.Lstat(proc.controlSocket)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeSocket == 0 {
				return errors.New("controlSocket is not a unix socket")
			}
			if os.Geteuid() == 0 && !s.opts.SkipChown {
				if err := os.Chown(proc.controlSocket, int(creds.UID), int(creds.GID)); err != nil {
					return fmt.Errorf("chown controlSocket failed: %w", err)
				}
			}
			if err := os.Chmod(proc.controlSocket, 0o600); err != nil {
				return fmt.Errorf("chmod controlSocket failed: %w", err)
			}
			return nil
		}
		select {
		case <-proc.done:
			return errors.New("yg-mihomo exited before control socket became ready")
		case <-deadline.C:
			return errors.New("timed out waiting for yg-mihomo control socket")
		case <-s.daemonCtx.Done():
			return errors.New("helper daemon shutting down")
		case <-ticker.C:
		}
	}
}

func (s *helperServer) watchOwner(ctx context.Context, proc *managedMihomo) {
	ticker := time.NewTicker(s.opts.WatchdogInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-proc.done:
			return
		case <-ticker.C:
			if !s.ownerStillMatches(proc) {
				s.stopByGeneration(proc.gen)
				return
			}
		}
	}
}

func (s *helperServer) ownerStillMatches(proc *managedMihomo) bool {
	if !s.opts.ProcessAlive(proc.ownerPid) {
		return false
	}
	if s.opts.ProcessExecPath != nil && proc.ownerExecPath != "" {
		if path, err := s.opts.ProcessExecPath(proc.ownerPid); err == nil && path != "" {
			realCur, err1 := filepath.EvalSymlinks(path)
			realOrig, err2 := filepath.EvalSymlinks(proc.ownerExecPath)
			if err1 == nil && err2 == nil && realCur != realOrig {
				return false
			}
		}
	}
	return true
}

func (s *helperServer) stopByGeneration(gen uint64) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.stateMu.RLock()
	cur := s.current
	s.stateMu.RUnlock()
	if cur == nil || cur.gen != gen {
		return
	}
	s.stopCurrentLocked()
	_ = s.clearSystemProxyLocked()
}

func (s *helperServer) setSystemProxy(httpPort, socksPort int) error {
	if httpPort < 1 || httpPort > 65535 || socksPort < 1 || socksPort > 65535 {
		return errors.New("system proxy ports must be in 1..65535")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	services := activeMacNetworkServices()
	if len(services) == 0 {
		return errors.New("no active network service found")
	}
	bypass := []string{"127.0.0.1", "localhost", "*.local", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "<local>"}
	var applied []string
	var lastErr error
	for _, svc := range services {
		cmds := [][]string{
			{"-setautoproxystate", svc, "off"},
			{"-setproxyautodiscovery", svc, "off"},
			{"-setwebproxy", svc, "127.0.0.1", strconv.Itoa(httpPort)},
			{"-setsecurewebproxy", svc, "127.0.0.1", strconv.Itoa(httpPort)},
			{"-setsocksfirewallproxy", svc, "127.0.0.1", strconv.Itoa(socksPort)},
			{"-setwebproxystate", svc, "on"},
			{"-setsecurewebproxystate", svc, "on"},
			{"-setsocksfirewallproxystate", svc, "on"},
			append([]string{"-setproxybypassdomains", svc}, bypass...),
		}
		svcOK := true
		for _, args := range cmds {
			if err := exec.Command("/usr/sbin/networksetup", args...).Run(); err != nil {
				lastErr = err
				svcOK = false
				break
			}
		}
		if svcOK {
			applied = append(applied, svc)
		}
	}
	if len(applied) == 0 {
		if lastErr != nil {
			return fmt.Errorf("failed to enable system proxy: %w", lastErr)
		}
		return errors.New("failed to enable system proxy")
	}
	s.proxyServices = applied
	return nil
}

func (s *helperServer) clearSystemProxy() error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.clearSystemProxyLocked()
}

func (s *helperServer) clearSystemProxyLocked() error {
	services := s.proxyServices
	if len(services) == 0 {
		services = activeMacNetworkServices()
	}
	var lastErr error
	for _, svc := range services {
		for _, args := range [][]string{
			{"-setwebproxystate", svc, "off"},
			{"-setsecurewebproxystate", svc, "off"},
			{"-setsocksfirewallproxystate", svc, "off"},
		} {
			if err := exec.Command("/usr/sbin/networksetup", args...).Run(); err != nil {
				lastErr = err
			}
		}
	}
	s.proxyServices = nil
	return lastErr
}

func activeMacNetworkServices() []string {
	out, err := exec.Command("/usr/sbin/networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil
	}
	var services []string
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "vpn") || strings.Contains(lower, "bridge") {
			continue
		}
		services = append(services, line)
	}
	return services
}

func (s *helperServer) stopCurrent() {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.stopCurrentLocked()
}

func (s *helperServer) stopCurrentLocked() {
	s.stateMu.RLock()
	proc := s.current
	s.stateMu.RUnlock()
	if proc == nil {
		return
	}
	s.terminateProcess(proc)
	s.stateMu.Lock()
	if s.current != nil && s.current.gen == proc.gen {
		s.current = nil
	}
	s.stateMu.Unlock()
}

func (s *helperServer) terminateProcess(proc *managedMihomo) {
	proc.stopWatchdog()
	if proc.cmd != nil && proc.cmd.Process != nil {
		_ = proc.cmd.Process.Signal(syscall.SIGTERM)
		timer := time.NewTimer(s.opts.StopTimeout)
		select {
		case <-proc.done:
			timer.Stop()
		case <-timer.C:
			_ = proc.cmd.Process.Kill()
			<-proc.done
		}
	}
	_ = removeStaleSocket(proc.controlSocket)
}

func lookupUserHomeDir(uid uint32) (string, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil || u.HomeDir == "" {
		return "", errors.New("user home lookup failed")
	}
	return u.HomeDir, nil
}

func validateCallerApp(creds peerCredentials, callerHome string) error {
	if creds.PID <= 0 || creds.ExecPath == "" || !filepath.IsAbs(creds.ExecPath) || hasControlChars(creds.ExecPath) {
		return errors.New("invalid caller executable")
	}
	if _, err := checkSafeRegularFile(creds.ExecPath, creds.UID, true); err != nil {
		return fmt.Errorf("unsafe caller executable: %w", err)
	}
	realExec, err := filepath.EvalSymlinks(creds.ExecPath)
	if err != nil {
		return errors.New("cannot resolve caller executable path")
	}
	if _, err := checkSafeRegularFile(realExec, creds.UID, true); err != nil {
		return fmt.Errorf("unsafe resolved caller executable: %w", err)
	}
	if err := checkAppBundleHierarchy(realExec, creds.UID); err != nil {
		return err
	}
	if realExec == helperInstalledAppExec {
		return nil
	}
	if isSharedTempPath(realExec) {
		return errors.New("caller executable in temporary directory is not allowed")
	}
	if !strings.HasSuffix(realExec, helperAppExecSuffix) {
		return errors.New("caller is not YG VPN.app")
	}
	if creds.UID != 0 {
		if callerHome == "" || !filepath.IsAbs(callerHome) {
			return errors.New("missing caller home directory")
		}
		realHome, err := filepath.EvalSymlinks(callerHome)
		if err != nil {
			return errors.New("cannot resolve caller home directory")
		}
		if !isSubpath(realExec, realHome) {
			return errors.New("development YG VPN.app must reside under caller home directory or /Applications")
		}
	} else {
		if !isSubpath(realExec, "/Applications") && !isSubpath(realExec, "/Users") {
			return errors.New("caller app outside controlled locations")
		}
	}
	return nil
}

func validateStartPaths(req helperRequest, creds peerCredentials, callerHome string) (validatedStartPaths, error) {
	if req.OwnerPid != 0 && req.OwnerPid != creds.PID {
		return validatedStartPaths{}, errors.New("ownerPid does not match caller PID")
	}
	ownerPid := creds.PID

	// 1. Validate mihomoPath: absolute, no symlink escape, basename yg-mihomo,
	// located under YG VPN.app/Contents/MacOS/yg-mihomo matching caller's app bundle, not world-writable.
	if req.MihomoPath == "" || !filepath.IsAbs(req.MihomoPath) || hasControlChars(req.MihomoPath) {
		return validatedStartPaths{}, errors.New("invalid mihomoPath")
	}
	if filepath.Base(req.MihomoPath) != "yg-mihomo" {
		return validatedStartPaths{}, errors.New("mihomoPath basename must be yg-mihomo")
	}
	cleanMihomo := filepath.Clean(req.MihomoPath)
	if !strings.HasSuffix(cleanMihomo, helperMihomoSuffix) {
		return validatedStartPaths{}, errors.New("mihomoPath must be inside YG VPN.app/Contents/MacOS")
	}
	if _, err := checkSafeRegularFile(cleanMihomo, creds.UID, true); err != nil {
		return validatedStartPaths{}, fmt.Errorf("unsafe mihomoPath: %w", err)
	}
	realMihomo, err := filepath.EvalSymlinks(cleanMihomo)
	if err != nil {
		return validatedStartPaths{}, errors.New("cannot resolve mihomoPath")
	}
	if !strings.HasSuffix(realMihomo, helperMihomoSuffix) {
		return validatedStartPaths{}, errors.New("mihomoPath symlink escapes YG VPN.app/Contents/MacOS")
	}
	if _, err := checkSafeRegularFile(realMihomo, creds.UID, true); err != nil {
		return validatedStartPaths{}, fmt.Errorf("unsafe resolved mihomoPath: %w", err)
	}
	if err := checkAppBundleHierarchy(realMihomo, creds.UID); err != nil {
		return validatedStartPaths{}, err
	}
	realCallerExec, err := filepath.EvalSymlinks(creds.ExecPath)
	if err != nil {
		return validatedStartPaths{}, errors.New("cannot resolve caller executable")
	}
	if filepath.Dir(realMihomo) != filepath.Dir(realCallerExec) {
		return validatedStartPaths{}, errors.New("mihomoPath must belong to the caller's YG VPN.app bundle")
	}

	// 2. Validate allowed base: <callerHome>/Library/Application Support/YG VPN
	if callerHome == "" || !filepath.IsAbs(callerHome) {
		return validatedStartPaths{}, errors.New("invalid caller home directory")
	}
	realHome, err := filepath.EvalSymlinks(callerHome)
	if err != nil {
		return validatedStartPaths{}, errors.New("cannot resolve caller home directory")
	}
	allowedBase := filepath.Join(realHome, "Library", "Application Support", "YG VPN")
	evalAllowedBase, err := filepath.EvalSymlinks(allowedBase)
	if err != nil {
		return validatedStartPaths{}, errors.New("YG VPN Application Support directory does not exist")
	}
	if !isSubpath(evalAllowedBase, realHome) {
		return validatedStartPaths{}, errors.New("YG VPN Application Support directory escapes caller home")
	}
	if err := checkSafeDirectory(evalAllowedBase, creds.UID); err != nil {
		return validatedStartPaths{}, fmt.Errorf("unsafe Application Support directory: %w", err)
	}

	// 3. Validate workDir under allowedBase.
	if req.WorkDir == "" || !filepath.IsAbs(req.WorkDir) || hasControlChars(req.WorkDir) {
		return validatedStartPaths{}, errors.New("invalid workDir")
	}
	realWorkDir, err := filepath.EvalSymlinks(req.WorkDir)
	if err != nil {
		return validatedStartPaths{}, errors.New("workDir does not exist")
	}
	if !isSubpath(realWorkDir, evalAllowedBase) {
		return validatedStartPaths{}, errors.New("workDir must reside under Library/Application Support/YG VPN")
	}
	if err := checkSafeDirectory(realWorkDir, creds.UID); err != nil {
		return validatedStartPaths{}, fmt.Errorf("unsafe workDir: %w", err)
	}

	// 4. Validate configPath under allowedBase (must be a regular file, not a symlink).
	if req.ConfigPath == "" || !filepath.IsAbs(req.ConfigPath) || hasControlChars(req.ConfigPath) {
		return validatedStartPaths{}, errors.New("invalid configPath")
	}
	if _, err := checkSafeRegularFile(req.ConfigPath, creds.UID, false); err != nil {
		return validatedStartPaths{}, fmt.Errorf("unsafe configPath: %w", err)
	}
	realConfigPath, err := filepath.EvalSymlinks(req.ConfigPath)
	if err != nil {
		return validatedStartPaths{}, errors.New("cannot resolve configPath")
	}
	if !isSubpath(realConfigPath, evalAllowedBase) {
		return validatedStartPaths{}, errors.New("configPath must reside under Library/Application Support/YG VPN")
	}

	// 5. Validate controlSocket parent under allowedBase.
	if req.ControlSocket == "" || !filepath.IsAbs(req.ControlSocket) || hasControlChars(req.ControlSocket) {
		return validatedStartPaths{}, errors.New("invalid controlSocket")
	}
	sockBase := filepath.Base(req.ControlSocket)
	if sockBase == "" || sockBase == "." || sockBase == ".." || strings.ContainsRune(sockBase, filepath.Separator) {
		return validatedStartPaths{}, errors.New("invalid controlSocket filename")
	}
	sockParent := filepath.Dir(req.ControlSocket)
	realSockParent, err := filepath.EvalSymlinks(sockParent)
	if err != nil {
		return validatedStartPaths{}, errors.New("controlSocket parent directory does not exist")
	}
	if !isSubpath(realSockParent, evalAllowedBase) {
		return validatedStartPaths{}, errors.New("controlSocket must reside under Library/Application Support/YG VPN")
	}
	if err := checkSafeDirectory(realSockParent, creds.UID); err != nil {
		return validatedStartPaths{}, fmt.Errorf("unsafe controlSocket directory: %w", err)
	}
	realControlSocket := filepath.Join(realSockParent, sockBase)
	if len(realControlSocket) > helperMaxUnixPathBytes {
		return validatedStartPaths{}, errors.New("controlSocket path exceeds Unix socket length limit")
	}
	if fi, err := os.Lstat(realControlSocket); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeSocket == 0 {
			return validatedStartPaths{}, errors.New("existing controlSocket path is not a unix socket")
		}
	} else if !os.IsNotExist(err) {
		return validatedStartPaths{}, errors.New("cannot inspect controlSocket path")
	}

	return validatedStartPaths{
		mihomoPath:    realMihomo,
		workDir:       realWorkDir,
		configPath:    realConfigPath,
		controlSocket: realControlSocket,
		callerHome:    realHome,
		ownerPid:      ownerPid,
		ownerExecPath: realCallerExec,
	}, nil
}

func checkAppBundleHierarchy(execPath string, callerUID uint32) error {
	macOSDir := filepath.Dir(execPath)
	contentsDir := filepath.Dir(macOSDir)
	appDir := filepath.Dir(contentsDir)
	for _, dir := range []string{macOSDir, contentsDir, appDir} {
		if err := checkSafeDirectory(dir, callerUID); err != nil {
			return fmt.Errorf("unsafe app bundle directory %s: %w", filepath.Base(dir), err)
		}
	}
	return nil
}

func checkSafeRegularFile(path string, expectedUID uint32, requireExec bool) (os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("must be a regular non-symlink file")
	}
	if fi.Mode().Perm()&0o002 != 0 {
		return nil, errors.New("file must not be world-writable")
	}
	if requireExec && fi.Mode().Perm()&0o111 == 0 {
		return nil, errors.New("file must be executable")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if st.Uid != 0 && st.Uid != expectedUID {
			return nil, errors.New("file owner does not match caller or root")
		}
	}
	return fi, nil
}

func checkSafeDirectory(path string, expectedUID uint32) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errors.New("must be a real directory")
	}
	if fi.Mode().Perm()&0o002 != 0 {
		return errors.New("directory must not be world-writable")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if st.Uid != 0 && st.Uid != expectedUID {
			return errors.New("directory owner does not match caller or root")
		}
	}
	return nil
}

func removeStaleSocket(path string) error {
	if path == "" {
		return nil
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeSocket == 0 {
		return errors.New("refusing to remove non-socket file")
	}
	return os.Remove(path)
}

func isSubpath(path, base string) bool {
	cleanPath := filepath.Clean(path)
	cleanBase := filepath.Clean(base)
	if cleanPath == cleanBase {
		return true
	}
	prefix := cleanBase
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return strings.HasPrefix(cleanPath, prefix)
}

func isSharedTempPath(path string) bool {
	for _, tmp := range []string{"/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp"} {
		if isSubpath(path, tmp) {
			return true
		}
	}
	return false
}
