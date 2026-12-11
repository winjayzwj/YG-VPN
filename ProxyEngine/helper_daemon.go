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
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	helperDefaultSocketPath        = "/var/run/com.winjay.personalvpn.helper.sock"
	helperDefaultProxySnapshotPath = "/var/db/com.winjay.personalvpn.helper-proxy.json"
	helperLegacyProxySnapshotPath  = "/var/run/com.winjay.personalvpn.helper-proxy.json"
	helperDefaultMihomoStatePath   = "/var/db/com.winjay.personalvpn.helper-mihomo.json"
	helperProtocolVersion          = "3"
	helperCallerBundleID           = "com.winjay.personalvpn"
	helperInstalledAppExec         = "/Applications/YG VPN.app/Contents/MacOS/YG VPN"
	helperAppExecSuffix            = "/YG VPN.app/Contents/MacOS/YG VPN"
	helperMihomoSuffix             = "/YG VPN.app/Contents/MacOS/yg-mihomo"
	helperMaxRequestBytes          = 64 << 10
	helperMaxUnixPathBytes         = 103
	helperConnReadTimeout          = 5 * time.Second
	helperConnWriteTimeout         = 5 * time.Second
)

var (
	macNetworkSetupBinary       = "/usr/sbin/networksetup"
	macNetworkSetupTimeout      = 3 * time.Second
	platformProcessStartTime    func(pid int) (sec int64, usec int64, ok bool)
	errSCPreferencesUnavailable = errors.New("SCPreferences backend unavailable")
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
	MihomoStatePath     string
	PeerCreds           func(*net.UnixConn) (peerCredentials, error)
	LookupHomeDir       func(uid uint32) (string, error)
	ValidateCaller      func(creds peerCredentials, callerHome string) error
	VerifyCodeSign      func(targetPath, expectedIdentifier string) error
	ProcessAlive        func(pid int) bool
	ProcessExecPath     func(pid int) (string, error)
	ProcessStartTime    func(pid int) (sec int64, usec int64, ok bool)
	SignalProcess       func(pid int, sig syscall.Signal) error
	WaitProcessExit     func(ctx context.Context, pid int) (exited bool, supported bool)
	WatchdogInterval    time.Duration
	StopTimeout         time.Duration
	ControlReadyTimeout time.Duration
	SkipChown           bool
	ChownPath           func(path string, uid, gid int) error
	RunNetworkSetup     func(args ...string) ([]byte, error)
	SCPrefRead          func() ([]scPrefServiceSnapshot, error)
	SCPrefApply         func([]scPrefServiceUpdate) error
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

type scPrefServiceSnapshot struct {
	Name    string               `json:"name"`
	Enabled bool                 `json:"enabled"`
	State   macServiceProxyState `json:"state"`
}

type scPrefEndpointPatch struct {
	SetServer bool   `json:"setServer,omitempty"`
	Server    string `json:"server,omitempty"`
	Port      int    `json:"port,omitempty"`
	SetEnable bool   `json:"setEnable,omitempty"`
	Enabled   bool   `json:"enabled,omitempty"`
}

type scPrefServiceUpdate struct {
	Service          string               `json:"service"`
	Web              *scPrefEndpointPatch `json:"web,omitempty"`
	SecureWeb        *scPrefEndpointPatch `json:"secureWeb,omitempty"`
	SOCKS            *scPrefEndpointPatch `json:"socks,omitempty"`
	SetAutoProxyURL  bool                 `json:"setAutoProxyUrl,omitempty"`
	AutoProxyURL     string               `json:"autoProxyUrl,omitempty"`
	SetAutoProxyOn   bool                 `json:"setAutoProxyOn,omitempty"`
	AutoProxyOn      bool                 `json:"autoProxyOn,omitempty"`
	SetAutoDiscovery bool                 `json:"setAutoDiscovery,omitempty"`
	AutoDiscoveryOn  bool                 `json:"autoDiscoveryOn,omitempty"`
	SetBypassDomains bool                 `json:"setBypassDomains,omitempty"`
	BypassDomains    []string             `json:"bypassDomains,omitempty"`
}

func (u scPrefServiceUpdate) hasChanges() bool {
	return u.Web != nil || u.SecureWeb != nil || u.SOCKS != nil ||
		u.SetAutoProxyURL || u.SetAutoProxyOn || u.SetAutoDiscovery || u.SetBypassDomains
}

type managedServiceProxy struct {
	Original         macServiceProxyState `json:"original"`
	WrittenHTTPPort  int                  `json:"writtenHttpPort"`
	WrittenSOCKSPort int                  `json:"writtenSocksPort"`
	Partial          bool                 `json:"partial,omitempty"`
}

type persistedProxySnapshot struct {
	Version       int                            `json:"version"`
	OwnerPid      int                            `json:"ownerPid,omitempty"`
	OwnerExecPath string                         `json:"ownerExecPath,omitempty"`
	Services      map[string]managedServiceProxy `json:"services"`
}

type persistedMihomoState struct {
	Version       int    `json:"version"`
	PID           int    `json:"pid"`
	MihomoPath    string `json:"mihomoPath"`
	ExecPath      string `json:"execPath,omitempty"`
	StartedAtUnix int64  `json:"startedAtUnix"`
	StartTimeSec  int64  `json:"startTimeSec,omitempty"`
	StartTimeUsec int64  `json:"startTimeUsec,omitempty"`
	WorkDir       string `json:"workDir,omitempty"`
	ConfigPath    string `json:"configPath,omitempty"`
	ControlSocket string `json:"controlSocket,omitempty"`
	CallerUID     uint32 `json:"callerUid,omitempty"`
	CallerGID     uint32 `json:"callerGid,omitempty"`
	OwnerPid      int    `json:"ownerPid,omitempty"`
	OwnerExecPath string `json:"ownerExecPath,omitempty"`
}

type helperServer struct {
	opts      helperOptions
	daemonCtx context.Context

	procMu                sync.Mutex
	proxyMu               sync.Mutex
	stateMu               sync.RWMutex
	mihomoStateMu         sync.Mutex
	mihomoStateGen        uint64
	nextGen               uint64
	current               *managedMihomo
	proxySnapshots        map[string]managedServiceProxy
	proxyOwnerPid         int
	proxyOwnerExecPath    string
	proxyLoadedFromLegacy bool
	proxyGen              uint64
	proxyWatchCancel      context.CancelFunc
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
		MihomoStatePath:     helperDefaultMihomoStatePath,
		PeerCreds:           peerCredentialsFromConn,
		LookupHomeDir:       lookupUserHomeDir,
		VerifyCodeSign:      verifyCodeSign,
		ProcessAlive:        processAlive,
		ProcessExecPath:     procPIDPath,
		ProcessStartTime:    platformProcessStartTime,
		SignalProcess:       syscall.Kill,
		WaitProcessExit:     waitProcessExit,
		WatchdogInterval:    1 * time.Second,
		StopTimeout:         5 * time.Second,
		ControlReadyTimeout: 5 * time.Second,
		RunNetworkSetup:     runMacNetworkSetup,
		SCPrefRead:          scPrefReadAllProxies,
		SCPrefApply:         scPrefApplyBatch,
		LoopbackPortAlive:   defaultLoopbackPortAlive,
		FlushDNSCache:       flushMacDNSCache,
	}
}

func runMacNetworkSetup(args ...string) ([]byte, error) {
	return runMacNetworkSetupWithTimeout(macNetworkSetupTimeout, args...)
}

func runMacNetworkSetupWithTimeout(timeout time.Duration, args ...string) ([]byte, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, macNetworkSetupBinary, args...)
	cmd.WaitDelay = 500 * time.Millisecond
	out, err := cmd.Output()
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return out, fmt.Errorf("networksetup timed out after %v: %w", timeout, context.DeadlineExceeded)
	}
	return out, err
}

func defaultLoopbackPortAlive(port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	for _, addr := range []string{
		fmt.Sprintf("127.0.0.1:%d", port),
		fmt.Sprintf("[::1]:%d", port),
	} {
		conn, err := net.DialTimeout("tcp", addr, 180*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
	}
	return false
}

func flushMacDNSCache() {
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
	if opts.VerifyCodeSign == nil {
		opts.VerifyCodeSign = def.VerifyCodeSign
	}
	opts.VerifyCodeSign = newCodeSignCache(opts.VerifyCodeSign)
	if opts.ProcessAlive == nil {
		opts.ProcessAlive = def.ProcessAlive
		if opts.WaitProcessExit == nil {
			opts.WaitProcessExit = def.WaitProcessExit
		}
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
		if opts.SCPrefRead == nil {
			opts.SCPrefRead = def.SCPrefRead
		}
		if opts.SCPrefApply == nil {
			opts.SCPrefApply = def.SCPrefApply
		}
	}
	if opts.LoopbackPortAlive == nil {
		opts.LoopbackPortAlive = def.LoopbackPortAlive
	}
	if opts.SignalProcess == nil {
		opts.SignalProcess = def.SignalProcess
	}
	if opts.ProcessStartTime == nil {
		opts.ProcessStartTime = def.ProcessStartTime
	}
	if strings.TrimSpace(opts.MihomoStatePath) == "" {
		if p := strings.TrimSpace(opts.ProxySnapshotPath); p != "" {
			opts.MihomoStatePath = filepath.Join(filepath.Dir(p), "helper-mihomo.json")
		} else if opts.SocketPath != "" && opts.SocketPath != helperDefaultSocketPath {
			opts.MihomoStatePath = filepath.Join(filepath.Dir(opts.SocketPath), "helper-mihomo.json")
		}
	}
	loaded, fromLegacy := loadProxySnapshots(opts.ProxySnapshotPath)
	return &helperServer{
		opts:                  opts,
		daemonCtx:             ctx,
		proxySnapshots:        loaded.Services,
		proxyOwnerPid:         loaded.OwnerPid,
		proxyOwnerExecPath:    loaded.OwnerExecPath,
		proxyLoadedFromLegacy: fromLegacy,
	}
}

func (s *helperServer) serve(ctx context.Context) error {
	if len(s.opts.SocketPath) == 0 || len(s.opts.SocketPath) > helperMaxUnixPathBytes {
		return errors.New("invalid helper socket path")
	}
	s.reclaimPersistedMihomo()
	s.reconcilePersistedProxySnapshots()
	if err := removeStaleSocket(s.opts.SocketPath); err != nil {
		s.stopProxyWatchdog()
		return err
	}
	ln, err := net.Listen("unix", s.opts.SocketPath)
	if err != nil {
		s.stopProxyWatchdog()
		return err
	}
	if err := os.Chmod(s.opts.SocketPath, 0o666); err != nil {
		ln.Close()
		s.stopProxyWatchdog()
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
	var validateErr error
	if s.opts.ValidateCaller != nil {
		validateErr = s.opts.ValidateCaller(creds, callerHome)
	} else {
		validateErr = validateCallerAppWithVerifier(creds, callerHome, s.opts.VerifyCodeSign)
	}
	if validateErr != nil {
		s.writeResponse(conn, helperResponse{OK: false, Error: "unauthorized caller: " + validateErr.Error()})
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
	case "flush-dns":
		s.flushDNSCache()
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
	s.procMu.Lock()
	defer s.procMu.Unlock()

	paths, err := validateStartPathsWithVerifier(req, creds, callerHome, s.opts.VerifyCodeSign)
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

	var startSec, startUsec int64
	if s.opts.ProcessStartTime != nil {
		if sec, usec, ok := s.opts.ProcessStartTime(cmd.Process.Pid); ok {
			startSec, startUsec = sec, usec
		}
	}
	procExecPath := paths.mihomoPath
	if s.opts.ProcessExecPath != nil {
		if p, err := s.opts.ProcessExecPath(cmd.Process.Pid); err == nil && p != "" {
			procExecPath = p
		}
	}
	s.saveMihomoState(gen, persistedMihomoState{
		Version:       1,
		PID:           cmd.Process.Pid,
		MihomoPath:    paths.mihomoPath,
		ExecPath:      procExecPath,
		StartedAtUnix: time.Now().Unix(),
		StartTimeSec:  startSec,
		StartTimeUsec: startUsec,
		WorkDir:       paths.workDir,
		ConfigPath:    paths.configPath,
		ControlSocket: paths.controlSocket,
		CallerUID:     creds.UID,
		CallerGID:     creds.GID,
		OwnerPid:      paths.ownerPid,
		OwnerExecPath: paths.ownerExecPath,
	})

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
		s.clearMihomoStateIfGen(gen)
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

type processExitCheckKey struct{}

func withProcessExitCheck(ctx context.Context, check func() bool) context.Context {
	return context.WithValue(ctx, processExitCheckKey{}, check)
}

func processExitCheckFromContext(ctx context.Context) func() bool {
	if ctx == nil {
		return nil
	}
	check, _ := ctx.Value(processExitCheckKey{}).(func() bool)
	return check
}

func (s *helperServer) waitForOwnerExit(ctx context.Context, pid int, execPath string) bool {
	if !s.pidStillMatches(pid, execPath) {
		return true
	}
	if s.opts.WaitProcessExit != nil {
		checkCtx := withProcessExitCheck(ctx, func() bool {
			return s.pidStillMatches(pid, execPath)
		})
		exited, supported := s.opts.WaitProcessExit(checkCtx, pid)
		if supported {
			if exited {
				return true
			}
			if ctx.Err() != nil {
				return false
			}
			if !s.pidStillMatches(pid, execPath) {
				return true
			}
		}
	}
	ticker := time.NewTicker(s.opts.WatchdogInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
			if !s.pidStillMatches(pid, execPath) {
				return true
			}
		}
	}
}

func (s *helperServer) watchOwner(ctx context.Context, proc *managedMihomo) {
	watchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-proc.done:
			cancel()
		case <-watchCtx.Done():
		}
	}()
	if s.waitForOwnerExit(watchCtx, proc.ownerPid, proc.ownerExecPath) {
		select {
		case <-proc.done:
			return
		case <-ctx.Done():
			return
		default:
		}
		s.stopByGeneration(proc.gen)
	}
}

func (s *helperServer) pidStillMatches(pid int, expectedExecPath string) bool {
	if pid <= 0 {
		return false
	}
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
	if s.waitForOwnerExit(ctx, ownerPid, ownerExecPath) {
		s.clearSystemProxyByGen(gen)
	}
}

func (s *helperServer) startProxyWatchdogLocked(ownerPid int, ownerExecPath string) {
	s.proxyGen++
	gen := s.proxyGen
	if s.proxyWatchCancel != nil {
		s.proxyWatchCancel()
		s.proxyWatchCancel = nil
	}
	if ownerPid > 0 {
		parentCtx := s.daemonCtx
		if parentCtx == nil {
			parentCtx = context.Background()
		}
		watchCtx, cancel := context.WithCancel(parentCtx)
		s.proxyWatchCancel = cancel
		go s.watchProxyOwner(watchCtx, gen, ownerPid, ownerExecPath)
	}
}

func (s *helperServer) stopProxyWatchdog() {
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	if s.proxyWatchCancel != nil {
		s.proxyWatchCancel()
		s.proxyWatchCancel = nil
	}
}

func (s *helperServer) reconcilePersistedProxySnapshots() {
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()

	if len(s.proxySnapshots) == 0 {
		if strings.TrimSpace(s.opts.ProxySnapshotPath) == helperDefaultProxySnapshotPath {
			removeRegularFileIfSafe(helperLegacyProxySnapshotPath)
		}
		return
	}
	if s.proxyOwnerPid <= 0 || !s.pidStillMatches(s.proxyOwnerPid, s.proxyOwnerExecPath) {
		_ = s.clearSystemProxyLocked()
		return
	}
	if s.proxyLoadedFromLegacy {
		s.saveProxySnapshotsLocked(s.proxySnapshots, s.proxyOwnerPid, s.proxyOwnerExecPath)
		s.proxyLoadedFromLegacy = false
	}
	s.startProxyWatchdogLocked(s.proxyOwnerPid, s.proxyOwnerExecPath)
}

func (s *helperServer) clearSystemProxyByGen(gen uint64) {
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	if s.proxyGen != gen || len(s.proxySnapshots) == 0 {
		return
	}
	_ = s.clearSystemProxyLocked()
}

func (s *helperServer) stopByGeneration(gen uint64) {
	s.procMu.Lock()
	s.stateMu.RLock()
	cur := s.current
	s.stateMu.RUnlock()
	if cur == nil || cur.gen != gen {
		s.procMu.Unlock()
		return
	}
	ownerPid := cur.ownerPid
	s.stopCurrentLocked()
	s.procMu.Unlock()

	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	if s.proxyOwnerPid != 0 && ownerPid != 0 && s.proxyOwnerPid != ownerPid && s.pidStillMatches(s.proxyOwnerPid, s.proxyOwnerExecPath) {
		return
	}
	_ = s.clearSystemProxyLocked()
}

func defaultMacProxyBypassDomains() []string {
	return []string{
		"127.0.0.1", "localhost", "*.local",
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
		"::1", "fe80::/10", "fc00::/7",
		"<local>",
	}
}

func (s *helperServer) useSCPref() bool {
	return s.opts.SCPrefRead != nil && s.opts.SCPrefApply != nil
}

func buildSetEndpointPatch(live macProxyEndpoint, port int) *scPrefEndpointPatch {
	needServer := live.Server != "127.0.0.1" || live.Port != port
	needEnable := !live.Enabled
	if !needServer && !needEnable {
		return nil
	}
	patch := &scPrefEndpointPatch{}
	if needServer {
		patch.SetServer = true
		patch.Server = "127.0.0.1"
		patch.Port = port
	}
	if needEnable {
		patch.SetEnable = true
		patch.Enabled = true
	}
	return patch
}

func buildSetProxyUpdate(svc string, live macServiceProxyState, httpPort, socksPort int, bypass []string) scPrefServiceUpdate {
	upd := scPrefServiceUpdate{Service: svc}
	if live.AutoProxyEnabled {
		upd.SetAutoProxyOn = true
		upd.AutoProxyOn = false
	}
	if live.AutoDiscoveryOn {
		upd.SetAutoDiscovery = true
		upd.AutoDiscoveryOn = false
	}
	if patch := buildSetEndpointPatch(live.Web, httpPort); patch != nil {
		upd.Web = patch
	}
	if patch := buildSetEndpointPatch(live.SecureWeb, httpPort); patch != nil {
		upd.SecureWeb = patch
	}
	if patch := buildSetEndpointPatch(live.SOCKS, socksPort); patch != nil {
		upd.SOCKS = patch
	}
	if !slices.Equal(live.BypassDomains, bypass) {
		upd.SetBypassDomains = true
		upd.BypassDomains = append([]string(nil), bypass...)
	}
	return upd
}

func (s *helperServer) buildRestoreEndpointPatch(orig macProxyEndpoint) *scPrefEndpointPatch {
	enable := orig.Enabled && orig.Server != "" && orig.Port > 0
	if enable && isLoopbackHost(orig.Server) && !s.isLoopbackPortAlive(orig.Port) {
		// Original loopback proxy (e.g., Clash 7890) is no longer listening:
		// force the endpoint off instead of stranding traffic on a dead port.
		enable = false
	}
	if enable {
		return &scPrefEndpointPatch{
			SetServer: true,
			Server:    orig.Server,
			Port:      orig.Port,
			SetEnable: true,
			Enabled:   true,
		}
	}
	patch := &scPrefEndpointPatch{
		SetServer: true,
		SetEnable: true,
		Enabled:   false,
	}
	// A disabled endpoint may still have a saved address that the user will re-enable later.
	if orig.Server != "" && orig.Port > 0 && (!orig.Enabled || !isLoopbackHost(orig.Server)) {
		patch.Server = orig.Server
		patch.Port = orig.Port
	}
	return patch
}

func (s *helperServer) setSystemProxy(httpPort, socksPort int, creds peerCredentials) error {
	if httpPort < 1 || httpPort > 65535 || socksPort < 1 || socksPort > 65535 {
		return errors.New("system proxy ports must be in 1..65535")
	}
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	if s.useSCPref() {
		if handled, err := s.setSystemProxyViaSCPrefLocked(httpPort, socksPort, creds); handled {
			return err
		}
	}
	return s.setSystemProxyViaNetworkSetupLocked(httpPort, socksPort, creds)
}

func (s *helperServer) setSystemProxyViaSCPrefLocked(httpPort, socksPort int, creds peerCredentials) (bool, error) {
	allSnaps, err := s.opts.SCPrefRead()
	if err != nil {
		return false, nil
	}
	active := make([]scPrefServiceSnapshot, 0, len(allSnaps))
	for _, snap := range allSnaps {
		if !snap.Enabled || strings.TrimSpace(snap.Name) == "" || isExcludedMacNetworkService(snap.Name) {
			continue
		}
		active = append(active, snap)
	}
	if len(active) == 0 {
		return true, errors.New("no active network service found")
	}

	bypass := defaultMacProxyBypassDomains()
	nextSnapshots := make(map[string]managedServiceProxy, len(active)+len(s.proxySnapshots))
	for svc, prev := range s.proxySnapshots {
		nextSnapshots[svc] = prev
	}
	updates := make([]scPrefServiceUpdate, 0, len(active))
	for _, item := range active {
		svc := item.Name
		live := item.State
		prev, hadPrev := s.proxySnapshots[svc]
		var orig macServiceProxyState
		if hadPrev && (serviceOwnedByYG(live, prev.WrittenHTTPPort, prev.WrittenSOCKSPort) || (prev.Partial && !serviceTakenOverByThirdParty(live, prev))) {
			orig = prev.Original
		} else {
			orig = s.sanitizeServiceProxyState(live)
		}
		if upd := buildSetProxyUpdate(svc, live, httpPort, socksPort, bypass); upd.hasChanges() {
			updates = append(updates, upd)
		}
		nextSnapshots[svc] = managedServiceProxy{
			Original:         orig,
			WrittenHTTPPort:  httpPort,
			WrittenSOCKSPort: socksPort,
			Partial:          true,
		}
	}

	if len(updates) > 0 {
		s.saveProxySnapshotsLocked(nextSnapshots, creds.PID, creds.ExecPath)
		if err := s.opts.SCPrefApply(updates); err != nil {
			if len(s.proxySnapshots) == 0 {
				s.removeProxySnapshotFileLocked()
			} else {
				s.saveProxySnapshotsLocked(s.proxySnapshots, s.proxyOwnerPid, s.proxyOwnerExecPath)
			}
			return false, nil
		}
	}

	for _, item := range active {
		snap := nextSnapshots[item.Name]
		snap.Partial = false
		nextSnapshots[item.Name] = snap
	}
	s.proxySnapshots = nextSnapshots
	s.proxyOwnerPid = creds.PID
	s.proxyOwnerExecPath = creds.ExecPath
	s.proxyLoadedFromLegacy = false
	s.saveProxySnapshotsLocked(nextSnapshots, creds.PID, creds.ExecPath)
	s.startProxyWatchdogLocked(creds.PID, creds.ExecPath)
	return true, nil
}

func (s *helperServer) setSystemProxyViaNetworkSetupLocked(httpPort, socksPort int, creds peerCredentials) error {
	services := s.activeMacNetworkServices()
	if len(services) == 0 {
		return errors.New("no active network service found")
	}
	bypass := defaultMacProxyBypassDomains()
	nextSnapshots := make(map[string]managedServiceProxy, len(services)+len(s.proxySnapshots))
	for svc, prev := range s.proxySnapshots {
		nextSnapshots[svc] = prev
	}
	type plannedService struct {
		name    string
		orig    macServiceProxyState
		prev    managedServiceProxy
		hadPrev bool
		cmds    [][]string
	}
	hp, sp := strconv.Itoa(httpPort), strconv.Itoa(socksPort)
	lives, liveErrs := s.readServicesProxy(services,
		"-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy",
		"-getautoproxyurl", "-getproxyautodiscovery", "-getproxybypassdomains")
	planned := make([]plannedService, 0, len(services))
	pending := false
	for i, svc := range services {
		live := lives[i]
		prev, hadPrev := s.proxySnapshots[svc]
		var orig macServiceProxyState
		if hadPrev && (serviceOwnedByYG(live, prev.WrittenHTTPPort, prev.WrittenSOCKSPort) || (liveErrs[i] == nil && prev.Partial && !serviceTakenOverByThirdParty(live, prev))) {
			// Preserve the true pre-takeover owner (e.g., Clash 7890 / PAC) across YG port updates or partial-write retries.
			orig = prev.Original
		} else {
			if err := liveErrs[i]; err != nil {
				return fmt.Errorf("cannot snapshot proxy settings for %s: %w", svc, err)
			}
			orig = s.sanitizeServiceProxyState(live)
		}
		// Diff-skip: only write items whose live value differs; a failed read disables skipping.
		known := liveErrs[i] == nil
		var cmds [][]string
		add := func(already bool, args ...string) {
			if !known || !already {
				cmds = append(cmds, args)
			}
		}
		add(!live.AutoProxyEnabled, "-setautoproxystate", svc, "off")
		add(!live.AutoDiscoveryOn, "-setproxyautodiscovery", svc, "off")
		add(live.Web.Server == "127.0.0.1" && live.Web.Port == httpPort, "-setwebproxy", svc, "127.0.0.1", hp)
		add(live.SecureWeb.Server == "127.0.0.1" && live.SecureWeb.Port == httpPort, "-setsecurewebproxy", svc, "127.0.0.1", hp)
		add(live.SOCKS.Server == "127.0.0.1" && live.SOCKS.Port == socksPort, "-setsocksfirewallproxy", svc, "127.0.0.1", sp)
		add(live.Web.Enabled, "-setwebproxystate", svc, "on")
		add(live.SecureWeb.Enabled, "-setsecurewebproxystate", svc, "on")
		add(live.SOCKS.Enabled, "-setsocksfirewallproxystate", svc, "on")
		add(slices.Equal(live.BypassDomains, bypass), append([]string{"-setproxybypassdomains", svc}, bypass...)...)
		pending = pending || len(cmds) > 0
		planned = append(planned, plannedService{name: svc, orig: orig, prev: prev, hadPrev: hadPrev, cmds: cmds})
		nextSnapshots[svc] = managedServiceProxy{
			Original:         orig,
			WrittenHTTPPort:  httpPort,
			WrittenSOCKSPort: socksPort,
			Partial:          true,
		}
	}
	// Persist pre-write snapshots before mutating any service so a crash or mid-sequence
	// failure never loses the user's original proxy/PAC configuration.
	if pending {
		s.saveProxySnapshotsLocked(nextSnapshots, creds.PID, creds.ExecPath)
	}

	applied := 0
	var lastErr error
	for _, item := range planned {
		svc := item.name
		done, failed := 0, false
		for _, args := range item.cmds {
			if _, err := s.opts.RunNetworkSetup(args...); err != nil {
				lastErr = err
				failed = true
				break
			}
			done++
		}
		if !failed {
			nextSnapshots[svc] = managedServiceProxy{
				Original:         item.orig,
				WrittenHTTPPort:  httpPort,
				WrittenSOCKSPort: socksPort,
			}
			applied++
			continue
		}
		if done == 0 {
			if item.hadPrev {
				nextSnapshots[svc] = item.prev
			} else {
				delete(nextSnapshots, svc)
			}
			continue
		}
		// At least one write already mutated this service: roll it back to orig,
		// or keep the Partial snapshot if rollback also fails.
		if s.rollbackServiceProxy(svc, item.orig) == nil {
			delete(nextSnapshots, svc)
		}
	}
	s.proxySnapshots = nextSnapshots
	if len(nextSnapshots) > 0 {
		s.proxyOwnerPid = creds.PID
		s.proxyOwnerExecPath = creds.ExecPath
		s.proxyLoadedFromLegacy = false
		s.saveProxySnapshotsLocked(nextSnapshots, creds.PID, creds.ExecPath)
		s.startProxyWatchdogLocked(creds.PID, creds.ExecPath)
	} else {
		if s.proxyWatchCancel != nil {
			s.proxyWatchCancel()
			s.proxyWatchCancel = nil
		}
		s.proxyOwnerPid = 0
		s.proxyOwnerExecPath = ""
		s.proxyLoadedFromLegacy = false
		s.removeProxySnapshotFileLocked()
	}
	if applied == 0 {
		if lastErr != nil {
			return fmt.Errorf("failed to enable system proxy: %w", lastErr)
		}
		return errors.New("failed to enable system proxy")
	}
	return nil
}

func (s *helperServer) clearSystemProxy() error {
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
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
	if s.useSCPref() {
		if s.clearSystemProxyViaSCPrefLocked() {
			return nil
		}
	}
	return s.clearSystemProxyViaNetworkSetupLocked()
}

func (s *helperServer) clearSystemProxyViaSCPrefLocked() bool {
	allSnaps, err := s.opts.SCPrefRead()
	if err != nil {
		return false
	}
	liveByName := make(map[string]macServiceProxyState, len(allSnaps))
	for _, snap := range allSnaps {
		if snap.Name != "" {
			liveByName[snap.Name] = snap.State
		}
	}

	services := make([]string, 0, len(s.proxySnapshots))
	for svc := range s.proxySnapshots {
		services = append(services, svc)
	}
	sort.Strings(services)

	updates := make([]scPrefServiceUpdate, 0, len(services))
	for _, svc := range services {
		live, exists := liveByName[svc]
		if !exists {
			// Skip services that no longer exist (e.g. removed USB/Thunderbolt interface)
			// so they are dropped cleanly and never block disconnect permanently.
			continue
		}
		snap := s.proxySnapshots[svc]
		takenOver := serviceTakenOverByThirdParty(live, snap)
		upd := scPrefServiceUpdate{Service: svc}
		ownedAny := false

		if endpointOwnedByYG(live.Web, snap.WrittenHTTPPort, snap.Partial) {
			ownedAny = true
			upd.Web = s.buildRestoreEndpointPatch(snap.Original.Web)
		}
		if endpointOwnedByYG(live.SecureWeb, snap.WrittenHTTPPort, snap.Partial) {
			ownedAny = true
			upd.SecureWeb = s.buildRestoreEndpointPatch(snap.Original.SecureWeb)
		}
		if endpointOwnedByYG(live.SOCKS, snap.WrittenSOCKSPort, snap.Partial) {
			ownedAny = true
			upd.SOCKS = s.buildRestoreEndpointPatch(snap.Original.SOCKS)
		}

		// Only restore shared PAC / AutoDiscovery / BypassDomains when no scheme on this
		// service was taken over by a third party (e.g., Clash Party).
		if (ownedAny || snap.Partial) && !takenOver {
			if snap.Original.AutoProxyEnabled && snap.Original.AutoProxyURL != "" {
				upd.SetAutoProxyURL = true
				upd.AutoProxyURL = snap.Original.AutoProxyURL
				upd.SetAutoProxyOn = true
				upd.AutoProxyOn = true
			}
			if snap.Original.AutoDiscoveryOn {
				upd.SetAutoDiscovery = true
				upd.AutoDiscoveryOn = true
			}
			upd.SetBypassDomains = true
			upd.BypassDomains = append([]string(nil), snap.Original.BypassDomains...)
		}

		if upd.hasChanges() {
			updates = append(updates, upd)
		}
	}

	if len(updates) > 0 {
		if err := s.opts.SCPrefApply(updates); err != nil {
			return false
		}
	}

	s.proxySnapshots = nil
	s.proxyOwnerPid = 0
	s.proxyOwnerExecPath = ""
	s.proxyLoadedFromLegacy = false
	s.removeProxySnapshotFileLocked()
	s.flushDNSCache()
	return true
}

func (s *helperServer) clearSystemProxyViaNetworkSetupLocked() error {
	services := make([]string, 0, len(s.proxySnapshots))
	for svc := range s.proxySnapshots {
		services = append(services, svc)
	}
	sort.Strings(services)

	// Skip services that no longer exist (e.g. removed USB/Thunderbolt interface)
	// so they are dropped from remaining and never block disconnect permanently.
	presentServices := services
	if existing, ok := s.existingMacNetworkServices(); ok {
		presentServices = make([]string, 0, len(services))
		for _, svc := range services {
			if _, exists := existing[svc]; exists {
				presentServices = append(presentServices, svc)
			}
		}
	}

	remaining := make(map[string]managedServiceProxy)
	restoredAny := false
	var lastErr error
	// Writes below only target items whose live value proves YG ownership, so they are never redundant.
	var lives []macServiceProxyState
	var readErrs []error
	if len(presentServices) > 0 {
		lives, readErrs = s.readServicesProxy(presentServices, "-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy")
	}
	for i, svc := range presentServices {
		snap := s.proxySnapshots[svc]
		live, readErr := lives[i], readErrs[i]
		svcErr := readErr
		ownedAny := false
		restoredSvc := false
		takenOver := serviceTakenOverByThirdParty(live, snap)

		for _, ep := range []struct {
			live, orig         macProxyEndpoint
			ygPort             int
			setFlag, stateFlag string
		}{
			{live.Web, snap.Original.Web, snap.WrittenHTTPPort, "-setwebproxy", "-setwebproxystate"},
			{live.SecureWeb, snap.Original.SecureWeb, snap.WrittenHTTPPort, "-setsecurewebproxy", "-setsecurewebproxystate"},
			{live.SOCKS, snap.Original.SOCKS, snap.WrittenSOCKSPort, "-setsocksfirewallproxy", "-setsocksfirewallproxystate"},
		} {
			if endpointOwnedByYG(ep.live, ep.ygPort, snap.Partial) {
				ownedAny = true
				if err := s.restoreProxyEndpoint(svc, ep.setFlag, ep.stateFlag, ep.orig); err != nil {
					svcErr = err
				} else {
					restoredAny = true
					restoredSvc = true
				}
			}
		}
		// Only restore shared PAC / AutoDiscovery / BypassDomains when no scheme on this
		// service was taken over by a third party (e.g., Clash Party).
		if (ownedAny || snap.Partial) && !takenOver && readErr == nil {
			if err := s.restoreSharedProxySettings(svc, snap.Original); err != nil {
				svcErr = err
			} else {
				restoredAny = true
				restoredSvc = true
			}
		}
		if svcErr != nil {
			lastErr = svcErr
			if restoredSvc {
				snap.Partial = true
			}
			remaining[svc] = snap
		}
	}
	if len(remaining) > 0 {
		s.proxySnapshots = remaining
		s.proxyLoadedFromLegacy = false
		s.saveProxySnapshotsLocked(remaining, s.proxyOwnerPid, s.proxyOwnerExecPath)
		if restoredAny {
			s.flushDNSCache()
		}
		return lastErr
	}
	s.proxySnapshots = nil
	s.proxyOwnerPid = 0
	s.proxyOwnerExecPath = ""
	s.proxyLoadedFromLegacy = false
	s.removeProxySnapshotFileLocked()
	s.flushDNSCache()
	return lastErr
}

func (s *helperServer) rollbackServiceProxy(svc string, orig macServiceProxyState) error {
	var lastErr error
	if err := s.restoreProxyEndpoint(svc, "-setwebproxy", "-setwebproxystate", orig.Web); err != nil {
		lastErr = err
	}
	if err := s.restoreProxyEndpoint(svc, "-setsecurewebproxy", "-setsecurewebproxystate", orig.SecureWeb); err != nil {
		lastErr = err
	}
	if err := s.restoreProxyEndpoint(svc, "-setsocksfirewallproxy", "-setsocksfirewallproxystate", orig.SOCKS); err != nil {
		lastErr = err
	}
	if err := s.restoreSharedProxySettings(svc, orig); err != nil {
		lastErr = err
	}
	return lastErr
}

func (s *helperServer) restoreSharedProxySettings(svc string, orig macServiceProxyState) error {
	var lastErr error
	if orig.AutoProxyEnabled && orig.AutoProxyURL != "" {
		if _, err := s.opts.RunNetworkSetup("-setautoproxyurl", svc, orig.AutoProxyURL); err != nil {
			lastErr = err
		}
		if _, err := s.opts.RunNetworkSetup("-setautoproxystate", svc, "on"); err != nil {
			lastErr = err
		}
	}
	if orig.AutoDiscoveryOn {
		if _, err := s.opts.RunNetworkSetup("-setproxyautodiscovery", svc, "on"); err != nil {
			lastErr = err
		}
	}
	bypassArgs := []string{"-setproxybypassdomains", svc}
	if len(orig.BypassDomains) > 0 {
		bypassArgs = append(bypassArgs, orig.BypassDomains...)
	} else {
		bypassArgs = append(bypassArgs, "Empty")
	}
	if _, err := s.opts.RunNetworkSetup(bypassArgs...); err != nil {
		lastErr = err
	}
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
	// A disabled endpoint may still have a saved address that the user will re-enable later.
	if orig.Server != "" && orig.Port > 0 && (!orig.Enabled || !isLoopbackHost(orig.Server)) {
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

func loadProxySnapshots(path string) (persistedProxySnapshot, bool) {
	path = strings.TrimSpace(path)
	if snap, ok := loadProxySnapshotFile(path); ok {
		return snap, false
	}
	if path == helperDefaultProxySnapshotPath {
		if snap, ok := loadProxySnapshotFile(helperLegacyProxySnapshotPath); ok {
			return snap, true
		}
	}
	return persistedProxySnapshot{}, false
}

func loadProxySnapshotFile(path string) (persistedProxySnapshot, bool) {
	path = strings.TrimSpace(path)
	if path == "" {
		return persistedProxySnapshot{}, false
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return persistedProxySnapshot{}, false
	}
	if fi.Size() <= 0 || fi.Size() > 1<<20 {
		return persistedProxySnapshot{}, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return persistedProxySnapshot{}, false
	}
	var persisted persistedProxySnapshot
	if err := json.Unmarshal(raw, &persisted); err != nil {
		return persistedProxySnapshot{}, false
	}
	if persisted.Version != 1 || len(persisted.Services) == 0 {
		return persistedProxySnapshot{}, false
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
		return persistedProxySnapshot{}, false
	}
	persisted.Services = loaded
	return persisted, true
}

func (s *helperServer) saveProxySnapshotsLocked(snapshots map[string]managedServiceProxy, ownerPid int, ownerExecPath string) {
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
		Version:       1,
		OwnerPid:      ownerPid,
		OwnerExecPath: ownerExecPath,
		Services:      snapshots,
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
	if path == helperDefaultProxySnapshotPath {
		removeRegularFileIfSafe(helperLegacyProxySnapshotPath)
	}
}

func (s *helperServer) removeProxySnapshotFileLocked() {
	path := strings.TrimSpace(s.opts.ProxySnapshotPath)
	if path == "" {
		return
	}
	removeRegularFileIfSafe(path)
	if path == helperDefaultProxySnapshotPath {
		removeRegularFileIfSafe(helperLegacyProxySnapshotPath)
	}
}

func removeRegularFileIfSafe(path string) {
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

// networkSetupReadSlots bounds concurrent read-only networksetup spawns on the fallback path.
var networkSetupReadSlots = make(chan struct{}, 8)

func (s *helperServer) readServicesProxy(services []string, flags ...string) ([]macServiceProxyState, []error) {
	states := make([]macServiceProxyState, len(services))
	errs := make([]error, len(services))
	var wg sync.WaitGroup
	for i, svc := range services {
		wg.Add(1)
		go func() {
			defer wg.Done()
			states[i], errs[i] = s.readServiceProxy(svc, flags...)
		}()
	}
	wg.Wait()
	return states, errs
}

// readServiceProxy runs the read-only queries concurrently and returns the first read error.
func (s *helperServer) readServiceProxy(svc string, flags ...string) (macServiceProxyState, error) {
	outs := make([][]byte, len(flags))
	errs := make([]error, len(flags))
	var wg sync.WaitGroup
	for i, flag := range flags {
		wg.Add(1)
		go func() {
			defer wg.Done()
			networkSetupReadSlots <- struct{}{}
			defer func() { <-networkSetupReadSlots }()
			outs[i], errs[i] = s.opts.RunNetworkSetup(flag, svc)
		}()
	}
	wg.Wait()
	var st macServiceProxyState
	var firstErr error
	for i, flag := range flags {
		if errs[i] != nil {
			if firstErr == nil {
				firstErr = errs[i]
			}
			continue
		}
		raw := string(outs[i])
		switch flag {
		case "-getwebproxy":
			st.Web = parseNetworkSetupProxyEndpoint(raw)
		case "-getsecurewebproxy":
			st.SecureWeb = parseNetworkSetupProxyEndpoint(raw)
		case "-getsocksfirewallproxy":
			st.SOCKS = parseNetworkSetupProxyEndpoint(raw)
		case "-getautoproxyurl":
			st.AutoProxyEnabled, st.AutoProxyURL = parseNetworkSetupAutoProxy(raw)
		case "-getproxyautodiscovery":
			st.AutoDiscoveryOn = parseNetworkSetupAutoDiscovery(raw)
		case "-getproxybypassdomains":
			st.BypassDomains = parseNetworkSetupBypassDomains(raw)
		}
	}
	return st, firstErr
}

func endpointMatchesYG(ep macProxyEndpoint, port int) bool {
	return ep.Enabled && ep.Server == "127.0.0.1" && ep.Port == port
}

func endpointOwnedByYG(ep macProxyEndpoint, port int, allowDisabled bool) bool {
	return (ep.Enabled || allowDisabled) && ep.Server == "127.0.0.1" && ep.Port == port
}

func serviceOwnedByYG(st macServiceProxyState, httpPort, socksPort int) bool {
	return endpointMatchesYG(st.Web, httpPort) ||
		endpointMatchesYG(st.SecureWeb, httpPort) ||
		endpointMatchesYG(st.SOCKS, socksPort)
}

func serviceTakenOverByThirdParty(live macServiceProxyState, snap managedServiceProxy) bool {
	takenOver := func(ep, orig macProxyEndpoint, ygPort int) bool {
		if !ep.Enabled || endpointMatchesYG(ep, ygPort) {
			return false
		}
		return !snap.Partial || ep != orig
	}
	return takenOver(live.Web, snap.Original.Web, snap.WrittenHTTPPort) ||
		takenOver(live.SecureWeb, snap.Original.SecureWeb, snap.WrittenHTTPPort) ||
		takenOver(live.SOCKS, snap.Original.SOCKS, snap.WrittenSOCKSPort)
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

func (s *helperServer) existingMacNetworkServices() (map[string]struct{}, bool) {
	out, err := s.opts.RunNetworkSetup("-listallnetworkservices")
	if err != nil {
		return nil, false
	}
	existing := make(map[string]struct{})
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "An asterisk") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "*"))
		if line != "" {
			existing[line] = struct{}{}
		}
	}
	return existing, true
}

func isExcludedMacNetworkService(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "vpn") || strings.Contains(lower, "bridge")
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
		if isExcludedMacNetworkService(line) {
			continue
		}
		services = append(services, line)
	}
	return services
}

func loadMihomoStateFile(path string) (persistedMihomoState, bool) {
	path = strings.TrimSpace(path)
	if path == "" {
		return persistedMihomoState{}, false
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return persistedMihomoState{}, false
	}
	if fi.Size() <= 0 || fi.Size() > 64<<10 {
		return persistedMihomoState{}, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return persistedMihomoState{}, false
	}
	var st persistedMihomoState
	if err := json.Unmarshal(raw, &st); err != nil {
		return persistedMihomoState{}, false
	}
	if st.Version != 1 || st.PID <= 0 {
		return persistedMihomoState{}, false
	}
	return st, true
}

func (s *helperServer) saveMihomoState(gen uint64, st persistedMihomoState) {
	s.mihomoStateMu.Lock()
	defer s.mihomoStateMu.Unlock()
	s.mihomoStateGen = gen
	path := strings.TrimSpace(s.opts.MihomoStatePath)
	if path == "" {
		return
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return
		}
	} else if !os.IsNotExist(err) {
		return
	}
	payload, err := json.Marshal(st)
	if err != nil {
		return
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".helper-mihomo-*.tmp")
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

func (s *helperServer) clearMihomoStateIfGen(gen uint64) {
	s.mihomoStateMu.Lock()
	defer s.mihomoStateMu.Unlock()
	if s.mihomoStateGen != gen {
		return
	}
	removeRegularFileIfSafe(strings.TrimSpace(s.opts.MihomoStatePath))
}

func pathsEqualResolved(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	cleanA, cleanB := filepath.Clean(a), filepath.Clean(b)
	if cleanA == cleanB {
		return true
	}
	realA, errA := filepath.EvalSymlinks(cleanA)
	realB, errB := filepath.EvalSymlinks(cleanB)
	return errA == nil && errB == nil && realA == realB
}

func (s *helperServer) reclaimPersistedMihomo() {
	s.mihomoStateMu.Lock()
	path := strings.TrimSpace(s.opts.MihomoStatePath)
	st, ok := loadMihomoStateFile(path)
	s.mihomoStateMu.Unlock()
	if !ok {
		return
	}
	defer func() {
		s.mihomoStateMu.Lock()
		if s.mihomoStateGen == 0 {
			removeRegularFileIfSafe(path)
		}
		s.mihomoStateMu.Unlock()
	}()

	if st.PID > 0 && st.PID != os.Getpid() &&
		st.MihomoPath != "" && filepath.IsAbs(st.MihomoPath) &&
		strings.HasSuffix(filepath.Clean(st.MihomoPath), helperMihomoSuffix) &&
		s.opts.ProcessAlive(st.PID) {
		matches := true
		verified := false
		if st.StartTimeSec > 0 && s.opts.ProcessStartTime != nil {
			sec, usec, ok := s.opts.ProcessStartTime(st.PID)
			if !ok || sec != st.StartTimeSec || usec != st.StartTimeUsec {
				matches = false
			} else {
				verified = true
			}
		}
		if matches && s.opts.ProcessExecPath != nil {
			expected := st.ExecPath
			if expected == "" {
				expected = st.MihomoPath
			}
			curPath, err := s.opts.ProcessExecPath(st.PID)
			if err != nil || curPath == "" || (!pathsEqualResolved(curPath, expected) && !pathsEqualResolved(curPath, st.MihomoPath)) {
				matches = false
			} else {
				verified = true
			}
		}
		if matches && verified && s.opts.SignalProcess != nil {
			_ = s.opts.SignalProcess(st.PID, syscall.SIGTERM)
			deadline := time.Now().Add(s.opts.StopTimeout)
			for time.Now().Before(deadline) && s.opts.ProcessAlive(st.PID) {
				time.Sleep(20 * time.Millisecond)
			}
			if s.opts.ProcessAlive(st.PID) {
				_ = s.opts.SignalProcess(st.PID, syscall.SIGKILL)
				killDeadline := time.Now().Add(500 * time.Millisecond)
				for time.Now().Before(killDeadline) && s.opts.ProcessAlive(st.PID) {
					time.Sleep(20 * time.Millisecond)
				}
			}
		}
	}

	if st.WorkDir != "" && filepath.IsAbs(st.WorkDir) && !hasControlChars(st.WorkDir) {
		s.restoreWorkDirOwnership(&managedMihomo{
			workDir:   st.WorkDir,
			callerUID: st.CallerUID,
			callerGID: st.CallerGID,
		})
	}
	if st.ControlSocket != "" && filepath.IsAbs(st.ControlSocket) && !hasControlChars(st.ControlSocket) && len(st.ControlSocket) <= helperMaxUnixPathBytes {
		_ = removeStaleSocket(st.ControlSocket)
	}
}

func (s *helperServer) stopCurrent() {
	s.procMu.Lock()
	defer s.procMu.Unlock()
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

type codeSignInfo struct {
	Identifier     string
	TeamIdentifier string
}

func parseCodeSignInfo(output string) codeSignInfo {
	var info codeSignInfo
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if info.Identifier == "" {
			if val, ok := strings.CutPrefix(line, "Identifier="); ok {
				info.Identifier = strings.TrimSpace(val)
				continue
			}
		}
		if info.TeamIdentifier == "" {
			if val, ok := strings.CutPrefix(line, "TeamIdentifier="); ok {
				info.TeamIdentifier = strings.TrimSpace(val)
			}
		}
	}
	return info
}

func hasRealTeamIdentifier(teamID string) bool {
	teamID = strings.TrimSpace(teamID)
	return teamID != "" && !strings.EqualFold(teamID, "not set")
}

func verifyCodeSignMetadata(info codeSignInfo, expectedTeamID, expectedIdentifier string) error {
	if !hasRealTeamIdentifier(info.TeamIdentifier) || info.TeamIdentifier != expectedTeamID {
		return fmt.Errorf("code signature team identifier mismatch (got %q)", info.TeamIdentifier)
	}
	if expectedIdentifier != "" && info.Identifier != expectedIdentifier {
		return fmt.Errorf("code signature identifier mismatch (got %q, want %q)", info.Identifier, expectedIdentifier)
	}
	return nil
}

const codeSignCacheTTL = 60 * time.Second

type fileStamp struct {
	dev, ino         uint64
	size             int64
	mtimeNs, ctimeNs int64
}

func statFileStamp(path string) (fileStamp, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileStamp{}, false
	}
	return fileStamp{
		dev:     uint64(st.Dev),
		ino:     uint64(st.Ino),
		size:    fi.Size(),
		mtimeNs: fi.ModTime().UnixNano(),
		ctimeNs: statCtimeNano(st),
	}, true
}

// newCodeSignCache memoizes successful signature checks; failures are never cached and any
// change to the file's dev/inode/size/mtime/ctime or TTL expiry forces a fresh verification.
// shortcut: keyed on the target file's stat only, so in-place edits to other bundle resources stay trusted until TTL expiry; shorten TTL or stat the bundle seal if that matters.
func newCodeSignCache(verify func(targetPath, expectedIdentifier string) error) func(string, string) error {
	type entry struct {
		stamp     fileStamp
		expiresAt time.Time
	}
	var mu sync.Mutex
	entries := map[string]entry{}
	return func(targetPath, expectedIdentifier string) error {
		key := targetPath + "\x00" + expectedIdentifier
		before, statOK := statFileStamp(targetPath)
		mu.Lock()
		e, hit := entries[key]
		mu.Unlock()
		if statOK && hit && e.stamp == before && time.Now().Before(e.expiresAt) {
			return nil
		}
		err := verify(targetPath, expectedIdentifier)
		after, afterOK := statFileStamp(targetPath)
		mu.Lock()
		defer mu.Unlock()
		// Cache only if the file did not change while codesign was running.
		if err == nil && statOK && afterOK && after == before {
			entries[key] = entry{stamp: before, expiresAt: time.Now().Add(codeSignCacheTTL)}
		} else {
			delete(entries, key)
		}
		return err
	}
}

func validateCallerApp(creds peerCredentials, callerHome string) error {
	return validateCallerAppWithVerifier(creds, callerHome, verifyCodeSign)
}

func validateCallerAppWithVerifier(creds peerCredentials, callerHome string, verifyFn func(targetPath, expectedIdentifier string) error) error {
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
	if realExec != helperInstalledAppExec {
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
	}
	if verifyFn != nil {
		if err := verifyFn(realExec, helperCallerBundleID); err != nil {
			return fmt.Errorf("caller code signature rejected: %w", err)
		}
	}
	return nil
}

func validateStartPaths(req helperRequest, creds peerCredentials, callerHome string) (validatedStartPaths, error) {
	return validateStartPathsWithVerifier(req, creds, callerHome, verifyCodeSign)
}

func validateStartPathsWithVerifier(req helperRequest, creds peerCredentials, callerHome string, verifyFn func(targetPath, expectedIdentifier string) error) (validatedStartPaths, error) {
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
	if verifyFn != nil {
		if err := verifyFn(realMihomo, ""); err != nil {
			return validatedStartPaths{}, fmt.Errorf("mihomo code signature rejected: %w", err)
		}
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
