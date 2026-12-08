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
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	helperDefaultSocketPath        = "/var/run/com.winjay.personalvpn.helper.sock"
	helperDefaultProxySnapshotPath = "/var/run/com.winjay.personalvpn.helper-proxy.json"
	helperProtocolVersion          = "1"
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
	ProxySnapshotPath   string
	PeerCreds           func(*net.UnixConn) (peerCredentials, error)
	LookupHomeDir       func(uid uint32) (string, error)
	ValidateCaller      func(creds peerCredentials, callerHome string) error
	ProcessAlive        func(pid int) bool
	ProcessExecPath     func(pid int) (string, error)
	WatchdogInterval    time.Duration
	StopTimeout         time.Duration
	ControlReadyTimeout time.Duration
	SkipChown           bool
	ChownPath           func(path string, uid, gid int) error
	RunNetworkSetup     func(args ...string) ([]byte, error)
	LoopbackPortAlive   func(port int) bool
	FlushDNSCache       func()
}

type managedMihomo struct {
	gen           uint64
	cmd           *exec.Cmd
	pid           int
	workDir       string
	callerUID     uint32
	callerGID     uint32
	configPath    string
	controlSocket string
	ownerPid      int
	ownerExecPath string
	done          chan struct{}
	stopWatchdog  context.CancelFunc
}

type macProxyEndpoint struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server,omitempty"`
	Port    int    `json:"port,omitempty"`
}

type macServiceProxyState struct {
	Web              macProxyEndpoint `json:"web"`
	SecureWeb        macProxyEndpoint `json:"secureWeb"`
	SOCKS            macProxyEndpoint `json:"socks"`
	AutoProxyEnabled bool             `json:"autoProxyEnabled,omitempty"`
	AutoProxyURL     string           `json:"autoProxyUrl,omitempty"`
	AutoDiscoveryOn  bool             `json:"autoDiscoveryOn,omitempty"`
	BypassDomains    []string         `json:"bypassDomains,omitempty"`
}

type managedServiceProxy struct {
	Original         macServiceProxyState `json:"original"`
	WrittenHTTPPort  int                  `json:"writtenHttpPort"`
	WrittenSOCKSPort int                  `json:"writtenSocksPort"`
}

type persistedProxySnapshot struct {
	Version  int                            `json:"version"`
	Services map[string]managedServiceProxy `json:"services"`
}

type helperServer struct {
	opts      helperOptions
	daemonCtx context.Context

	opMu             sync.Mutex
	stateMu          sync.RWMutex
	nextGen          uint64
	current          *managedMihomo
	proxySnapshots   map[string]managedServiceProxy
	proxyGen         uint64
	proxyWatchCancel context.CancelFunc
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
		ProxySnapshotPath:   helperDefaultProxySnapshotPath,
		PeerCreds:           peerCredentialsFromConn,
		LookupHomeDir:       lookupUserHomeDir,
		ValidateCaller:      validateCallerApp,
		ProcessAlive:        processAlive,
		ProcessExecPath:     procPIDPath,
		WatchdogInterval:    1 * time.Second,
		StopTimeout:         5 * time.Second,
		ControlReadyTimeout: 5 * time.Second,
		RunNetworkSetup:     runMacNetworkSetup,
		LoopbackPortAlive:   defaultLoopbackPortAlive,
		FlushDNSCache:       defaultFlushMacDNSCache,
	}
}

func runMacNetworkSetup(args ...string) ([]byte, error) {
	return exec.Command("/usr/sbin/networksetup", args...).Output()
}

func defaultLoopbackPortAlive(port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 180*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func defaultFlushMacDNSCache() {
	if runtime.GOOS != "darwin" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = exec.CommandContext(ctx, "/usr/bin/dscacheutil", "-flushcache").Run()
		_ = exec.CommandContext(ctx, "/usr/bin/killall", "-HUP", "mDNSResponder").Run()
	}()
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
	if opts.RunNetworkSetup == nil {
		opts.RunNetworkSetup = def.RunNetworkSetup
	}
	if opts.LoopbackPortAlive == nil {
		opts.LoopbackPortAlive = def.LoopbackPortAlive
	}
	return &helperServer{
		opts:           opts,
		daemonCtx:      ctx,
		proxySnapshots: loadProxySnapshots(opts.ProxySnapshotPath),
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
		if err := s.setSystemProxy(req.HTTPPort, req.SOCKSPort, creds); err != nil {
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
		workDir:       paths.workDir,
		callerUID:     creds.UID,
		callerGID:     creds.GID,
		configPath:    paths.configPath,
		controlSocket: paths.controlSocket,
		ownerPid:      paths.ownerPid,
		ownerExecPath: paths.ownerExecPath,
		done:          done,
		stopWatchdog:  stopWatchdog,
	}

	go func() {
		_ = cmd.Wait()
		s.restoreWorkDirOwnership(proc)
		_ = removeStaleSocket(paths.controlSocket)
		close(done)
		stopWatchdog()
		s.stateMu.Lock()
		if s.current != nil && s.current.gen == gen {
			s.current = nil
		}
		s.stateMu.Unlock()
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
	return s.pidStillMatches(proc.ownerPid, proc.ownerExecPath)
}

func (s *helperServer) pidStillMatches(pid int, expectedExecPath string) bool {
	if !s.opts.ProcessAlive(pid) {
		return false
	}
	if s.opts.ProcessExecPath != nil && expectedExecPath != "" {
		if path, err := s.opts.ProcessExecPath(pid); err == nil && path != "" {
			realCur, err1 := filepath.EvalSymlinks(path)
			realOrig, err2 := filepath.EvalSymlinks(expectedExecPath)
			if err1 == nil && err2 == nil && realCur != realOrig {
				return false
			}
		}
	}
	return true
}

func (s *helperServer) watchProxyOwner(ctx context.Context, gen uint64, ownerPid int, ownerExecPath string) {
	ticker := time.NewTicker(s.opts.WatchdogInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !s.pidStillMatches(ownerPid, ownerExecPath) {
				s.clearSystemProxyByGen(gen)
				return
			}
		}
	}
}

func (s *helperServer) clearSystemProxyByGen(gen uint64) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.proxyGen != gen || len(s.proxySnapshots) == 0 {
		return
	}
	_ = s.clearSystemProxyLocked()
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

func (s *helperServer) setSystemProxy(httpPort, socksPort int, creds peerCredentials) error {
	if httpPort < 1 || httpPort > 65535 || socksPort < 1 || socksPort > 65535 {
		return errors.New("system proxy ports must be in 1..65535")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	services := s.activeMacNetworkServices()
	if len(services) == 0 {
		return errors.New("no active network service found")
	}
	bypass := []string{"127.0.0.1", "localhost", "*.local", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "<local>"}
	nextSnapshots := make(map[string]managedServiceProxy, len(services)+len(s.proxySnapshots))
	for svc, prev := range s.proxySnapshots {
		nextSnapshots[svc] = prev
	}
	applied := 0
	var lastErr error
	for _, svc := range services {
		live := s.readServiceProxyState(svc)
		var orig macServiceProxyState
		if prev, ok := s.proxySnapshots[svc]; ok && serviceOwnedByYG(live, prev.WrittenHTTPPort, prev.WrittenSOCKSPort) {
			// Preserve the true pre-takeover owner (e.g., Clash 7890) across YG port updates.
			orig = prev.Original
		} else {
			orig = s.sanitizeServiceProxyState(live)
		}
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
			if _, err := s.opts.RunNetworkSetup(args...); err != nil {
				lastErr = err
				svcOK = false
				break
			}
		}
		if svcOK {
			nextSnapshots[svc] = managedServiceProxy{
				Original:         orig,
				WrittenHTTPPort:  httpPort,
				WrittenSOCKSPort: socksPort,
			}
			applied++
		}
	}
	if applied == 0 {
		if lastErr != nil {
			return fmt.Errorf("failed to enable system proxy: %w", lastErr)
		}
		return errors.New("failed to enable system proxy")
	}
	s.proxySnapshots = nextSnapshots
	s.saveProxySnapshotsLocked(nextSnapshots)
	s.proxyGen++
	gen := s.proxyGen
	if s.proxyWatchCancel != nil {
		s.proxyWatchCancel()
		s.proxyWatchCancel = nil
	}
	if creds.PID > 0 {
		watchCtx, cancel := context.WithCancel(s.daemonCtx)
		s.proxyWatchCancel = cancel
		go s.watchProxyOwner(watchCtx, gen, creds.PID, creds.ExecPath)
	}
	return nil
}

func (s *helperServer) clearSystemProxy() error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.clearSystemProxyLocked()
}

func (s *helperServer) clearSystemProxyLocked() error {
	if s.proxyWatchCancel != nil {
		s.proxyWatchCancel()
		s.proxyWatchCancel = nil
	}
	if len(s.proxySnapshots) == 0 {
		s.removeProxySnapshotFileLocked()
		return nil
	}
	services := make([]string, 0, len(s.proxySnapshots))
	for svc := range s.proxySnapshots {
		services = append(services, svc)
	}
	sort.Strings(services)

	var lastErr error
	for _, svc := range services {
		snap := s.proxySnapshots[svc]
		live := s.readServiceProxyState(svc)
		ownedAny := false

		if endpointMatchesYG(live.Web, snap.WrittenHTTPPort) {
			ownedAny = true
			if err := s.restoreProxyEndpoint(svc, "-setwebproxy", "-setwebproxystate", snap.Original.Web); err != nil {
				lastErr = err
			}
		}
		if endpointMatchesYG(live.SecureWeb, snap.WrittenHTTPPort) {
			ownedAny = true
			if err := s.restoreProxyEndpoint(svc, "-setsecurewebproxy", "-setsecurewebproxystate", snap.Original.SecureWeb); err != nil {
				lastErr = err
			}
		}
		if endpointMatchesYG(live.SOCKS, snap.WrittenSOCKSPort) {
			ownedAny = true
			if err := s.restoreProxyEndpoint(svc, "-setsocksfirewallproxy", "-setsocksfirewallproxystate", snap.Original.SOCKS); err != nil {
				lastErr = err
			}
		}
		if !ownedAny {
			// Another proxy manager (e.g., Clash) already reclaimed all schemes; leave it untouched.
			continue
		}
		if snap.Original.AutoProxyEnabled && snap.Original.AutoProxyURL != "" {
			if _, err := s.opts.RunNetworkSetup("-setautoproxyurl", svc, snap.Original.AutoProxyURL); err != nil {
				lastErr = err
			}
			if _, err := s.opts.RunNetworkSetup("-setautoproxystate", svc, "on"); err != nil {
				lastErr = err
			}
		}
		if snap.Original.AutoDiscoveryOn {
			if _, err := s.opts.RunNetworkSetup("-setproxyautodiscovery", svc, "on"); err != nil {
				lastErr = err
			}
		}
		bypassArgs := []string{"-setproxybypassdomains", svc}
		if len(snap.Original.BypassDomains) > 0 {
			bypassArgs = append(bypassArgs, snap.Original.BypassDomains...)
		} else {
			bypassArgs = append(bypassArgs, "Empty")
		}
		if _, err := s.opts.RunNetworkSetup(bypassArgs...); err != nil {
			lastErr = err
		}
	}
	s.proxySnapshots = nil
	s.removeProxySnapshotFileLocked()
	s.flushDNSCache()
	return lastErr
}

func (s *helperServer) restoreProxyEndpoint(svc, setFlag, stateFlag string, orig macProxyEndpoint) error {
	var lastErr error
	enable := orig.Enabled && orig.Server != "" && orig.Port > 0
	if enable && isLoopbackHost(orig.Server) && !s.isLoopbackPortAlive(orig.Port) {
		// Original loopback proxy (e.g., Clash 7890) is no longer listening:
		// force the endpoint off instead of stranding traffic on a dead port.
		enable = false
	}
	if enable {
		if _, err := s.opts.RunNetworkSetup(setFlag, svc, orig.Server, strconv.Itoa(orig.Port)); err != nil {
			lastErr = err
		}
		if _, err := s.opts.RunNetworkSetup(stateFlag, svc, "on"); err != nil {
			lastErr = err
		}
		return lastErr
	}
	if orig.Server != "" && orig.Port > 0 && !isLoopbackHost(orig.Server) {
		if _, err := s.opts.RunNetworkSetup(setFlag, svc, orig.Server, strconv.Itoa(orig.Port)); err != nil {
			lastErr = err
		}
	}
	if _, err := s.opts.RunNetworkSetup(stateFlag, svc, "off"); err != nil {
		lastErr = err
	}
	return lastErr
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if h == "127.0.0.1" || h == "localhost" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func (s *helperServer) isLoopbackPortAlive(port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	if s.opts.LoopbackPortAlive != nil {
		return s.opts.LoopbackPortAlive(port)
	}
	return defaultLoopbackPortAlive(port)
}

func (s *helperServer) sanitizeProxyEndpoint(ep macProxyEndpoint) macProxyEndpoint {
	if ep.Enabled && isLoopbackHost(ep.Server) && !s.isLoopbackPortAlive(ep.Port) {
		return macProxyEndpoint{}
	}
	return ep
}

func (s *helperServer) sanitizeServiceProxyState(st macServiceProxyState) macServiceProxyState {
	st.Web = s.sanitizeProxyEndpoint(st.Web)
	st.SecureWeb = s.sanitizeProxyEndpoint(st.SecureWeb)
	st.SOCKS = s.sanitizeProxyEndpoint(st.SOCKS)
	return st
}

func (s *helperServer) flushDNSCache() {
	if s.opts.FlushDNSCache != nil {
		s.opts.FlushDNSCache()
	}
}

func loadProxySnapshots(path string) map[string]managedServiceProxy {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil
	}
	if fi.Size() <= 0 || fi.Size() > 1<<20 {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var persisted persistedProxySnapshot
	if err := json.Unmarshal(raw, &persisted); err != nil {
		return nil
	}
	if persisted.Version != 1 || len(persisted.Services) == 0 {
		return nil
	}
	loaded := make(map[string]managedServiceProxy, len(persisted.Services))
	for svc, entry := range persisted.Services {
		if strings.TrimSpace(svc) == "" {
			continue
		}
		validHTTP := entry.WrittenHTTPPort >= 1 && entry.WrittenHTTPPort <= 65535
		validSOCKS := entry.WrittenSOCKSPort >= 1 && entry.WrittenSOCKSPort <= 65535
		if !validHTTP && !validSOCKS {
			continue
		}
		loaded[svc] = entry
	}
	if len(loaded) == 0 {
		return nil
	}
	return loaded
}

func (s *helperServer) saveProxySnapshotsLocked(snapshots map[string]managedServiceProxy) {
	path := strings.TrimSpace(s.opts.ProxySnapshotPath)
	if path == "" {
		return
	}
	if len(snapshots) == 0 {
		s.removeProxySnapshotFileLocked()
		return
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return
		}
	} else if !os.IsNotExist(err) {
		return
	}
	payload, err := json.Marshal(persistedProxySnapshot{
		Version:  1,
		Services: snapshots,
	})
	if err != nil {
		return
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".helper-proxy-*.tmp")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Close(); err != nil {
		return
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return
	}
	cleanupTmp = false
}

func (s *helperServer) removeProxySnapshotFileLocked() {
	path := strings.TrimSpace(s.opts.ProxySnapshotPath)
	if path == "" {
		return
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return
	}
	_ = os.Remove(path)
}

func (s *helperServer) readServiceProxyState(svc string) macServiceProxyState {
	var st macServiceProxyState
	if out, err := s.opts.RunNetworkSetup("-getwebproxy", svc); err == nil {
		st.Web = parseNetworkSetupProxyEndpoint(string(out))
	}
	if out, err := s.opts.RunNetworkSetup("-getsecurewebproxy", svc); err == nil {
		st.SecureWeb = parseNetworkSetupProxyEndpoint(string(out))
	}
	if out, err := s.opts.RunNetworkSetup("-getsocksfirewallproxy", svc); err == nil {
		st.SOCKS = parseNetworkSetupProxyEndpoint(string(out))
	}
	if out, err := s.opts.RunNetworkSetup("-getautoproxyurl", svc); err == nil {
		st.AutoProxyEnabled, st.AutoProxyURL = parseNetworkSetupAutoProxy(string(out))
	}
	if out, err := s.opts.RunNetworkSetup("-getproxyautodiscovery", svc); err == nil {
		st.AutoDiscoveryOn = parseNetworkSetupAutoDiscovery(string(out))
	}
	if out, err := s.opts.RunNetworkSetup("-getproxybypassdomains", svc); err == nil {
		st.BypassDomains = parseNetworkSetupBypassDomains(string(out))
	}
	return st
}

func endpointMatchesYG(ep macProxyEndpoint, port int) bool {
	return ep.Enabled && ep.Server == "127.0.0.1" && ep.Port == port
}

func serviceOwnedByYG(st macServiceProxyState, httpPort, socksPort int) bool {
	return endpointMatchesYG(st.Web, httpPort) ||
		endpointMatchesYG(st.SecureWeb, httpPort) ||
		endpointMatchesYG(st.SOCKS, socksPort)
}

func parseNetworkSetupProxyEndpoint(raw string) macProxyEndpoint {
	var ep macProxyEndpoint
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch key {
		case "Enabled":
			ep.Enabled = strings.EqualFold(val, "yes")
		case "Server":
			if val != "" && !strings.EqualFold(val, "(null)") {
				ep.Server = val
			}
		case "Port":
			if p, err := strconv.Atoi(val); err == nil && p > 0 && p <= 65535 {
				ep.Port = p
			}
		}
	}
	return ep
}

func parseNetworkSetupAutoProxy(raw string) (bool, string) {
	var enabled bool
	var url string
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch key {
		case "Enabled":
			enabled = strings.EqualFold(val, "yes")
		case "URL":
			if val != "" && !strings.EqualFold(val, "(null)") {
				url = val
			}
		}
	}
	return enabled, url
}

func parseNetworkSetupAutoDiscovery(raw string) bool {
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "Auto Proxy Discovery") {
			return strings.EqualFold(strings.TrimSpace(v), "on")
		}
	}
	return false
}

func parseNetworkSetupBypassDomains(raw string) []string {
	var domains []string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "There aren't any Bypass Domains") {
			continue
		}
		domains = append(domains, trimmed)
	}
	return domains
}

func (s *helperServer) activeMacNetworkServices() []string {
	out, err := s.opts.RunNetworkSetup("-listallnetworkservices")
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
	s.flushDNSCache()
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

func (s *helperServer) restoreWorkDirOwnership(proc *managedMihomo) {
	if proc == nil || proc.workDir == "" || s.opts.SkipChown {
		return
	}
	chownFn := s.opts.ChownPath
	if chownFn == nil {
		if os.Geteuid() != 0 {
			return
		}
		chownFn = os.Lchown
	}
	restoreWorkDirArtifacts(proc.workDir, proc.callerUID, proc.callerGID, chownFn)
}

func restoreWorkDirArtifacts(workDir string, uid, gid uint32, chownFn func(path string, uid, gid int) error) {
	if workDir == "" || chownFn == nil {
		return
	}
	fi, err := os.Lstat(workDir)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return
	}
	for _, sub := range []string{"providers", "proxy-providers", "rule-providers"} {
		target := filepath.Join(workDir, sub)
		subInfo, err := os.Lstat(target)
		if err != nil || subInfo.Mode()&os.ModeSymlink != 0 || !subInfo.IsDir() {
			continue
		}
		chownTreeNoSymlink(target, int(uid), int(gid), chownFn, 0)
	}
	cacheFile := filepath.Join(workDir, "cache.db")
	if cfi, err := os.Lstat(cacheFile); err == nil && cfi.Mode()&os.ModeSymlink == 0 && cfi.Mode().IsRegular() {
		_ = chownFn(cacheFile, int(uid), int(gid))
	}
}

func chownTreeNoSymlink(path string, uid, gid int, chownFn func(path string, uid, gid int) error, depth int) {
	const maxDepth = 16
	if depth > maxDepth {
		return
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		return
	}
	if fi.IsDir() {
		_ = chownFn(path, uid, gid)
		if depth == maxDepth {
			return
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return
		}
		for _, entry := range entries {
			name := entry.Name()
			if name == "" || name == "." || name == ".." {
				continue
			}
			chownTreeNoSymlink(filepath.Join(path, name), uid, gid, chownFn, depth+1)
		}
		return
	}
	if fi.Mode().IsRegular() {
		_ = chownFn(path, uid, gid)
	}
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
