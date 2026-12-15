// Package engine owns a user's Mihomo process, local controller and session resources.
package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	randv2 "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ygvpn/windows/platform"
	"ygvpn/windows/profiles"
)

const (
	selectedCacheOwnerFile = ".selected-cache-owner"
	mihomoCacheDBFile      = "cache.db"
)

// flushDNSCache clears OS resolver caches after Mihomo/TUN teardown; tests may swap it.
var flushDNSCache = platform.FlushDNSCache

// lookupRelayIPAddrs resolves SSH relay hostnames for TUN route-exclusion and IP pinning; tests may swap it.
var lookupRelayIPAddrs = net.DefaultResolver.LookupIPAddr

const (
	HealthChecking    = "checking"
	HealthHealthy     = "healthy"
	HealthDegraded    = "degraded"
	HealthUnreachable = "unreachable"
)

type ProbeEvidence struct {
	NetworkAvailable bool      `json:"networkAvailable"`
	Latency          string    `json:"latency"`
	Exit             string    `json:"exit"`
	DNS              string    `json:"dns"`
	Reason           string    `json:"reason"`
	CheckedAt        time.Time `json:"checkedAt,omitzero"`
}

type Status struct {
	TUNUplink    uint64    `json:"-"`
	Label        string    `json:"label,omitempty"`
	Health       string    `json:"health,omitempty"`
	Running      bool      `json:"running"`
	Phase        string    `json:"phase"`
	Mode         string    `json:"mode,omitempty"`
	PrimaryGroup string    `json:"primaryGroup,omitempty"`
	Bridge       string    `json:"bridge,omitempty"`
	SystemProxy  bool      `json:"systemProxy"`
	TUN          bool      `json:"tun"`
	MixedPort    int       `json:"mixedPort,omitempty"`
	HTTPPort     int       `json:"httpPort,omitempty"`
	SocksPort    int       `json:"socksPort,omitempty"`
	RX           int64     `json:"rxBytes"`
	TX           int64     `json:"txBytes"`
	RXRate       int64     `json:"rxRate"`
	TXRate       int64     `json:"txRate"`
	StartedAt    time.Time `json:"startedAt,omitzero"`
	ExitIP       string    `json:"exitIP,omitempty"`
	LatencyMS    int       `json:"latencyMS,omitempty"`
	LastError    string    `json:"lastError,omitempty"`

	ExitVerified   bool          `json:"exitVerified"`
	LastVerifiedAt time.Time     `json:"lastVerifiedAt,omitzero"`
	Evidence       ProbeEvidence `json:"evidence,omitzero"`
}

type Engine struct {
	dir, assets   string
	lifecycle     sync.Mutex
	proxyLease    platform.ProxyLease
	geoMu         sync.Mutex
	updateMu      sync.Mutex
	preferencesMu sync.Mutex
	mu            sync.RWMutex
	active        *session
	status        Status
	stats         func(string, int64, int64)

	pathHints          atomic.Uint64
	networkUnavailable bool
	networkPath        string
	probeMu            sync.Mutex // A canceled session can still be draining its last request.
}
type session struct {
	ctx                   context.Context
	cancel                context.CancelFunc
	dir, profile, primary string
	isSubscription        bool
	routeRoot             string
	contentHash           string
	cacheDir              string
	cacheOwner            string
	selectMu              sync.Mutex
	changing              atomic.Int32
	control               controller
	providerErrors        func() map[string]string
	probe                 int
	probeDone             chan struct{} // Identifies the current probe under Engine.mu.
	probeCancel           context.CancelFunc
	probeAfter            time.Time
	probePending          bool
	resetDNS              bool
	failedProbes          int
	firstFailure          time.Time
	probeRoute            []string
	proofEpoch            uint64
	watchRoute            bool
	watchStamp            string
	watchTime             time.Time
	relaySlot             *atomic.Pointer[relayAttemptStdin]
	verifiedRelay         *relayAttemptStdin
	probeClientOnce       sync.Once
	probeClient           atomic.Pointer[http.Client]
	process               *child
	bridgeDone            <-chan struct{}
	bridgeStop            func()
	bridgeRedial          func()
	tun                   *platform.TUNSession
	tunPorts              []int
	tunPortsLost          bool
	restoreProxy          func() error
	systemPort            int
	proxyMu               sync.Mutex
	withdrawn             bool
	bypassed              bool
	sampleMu              sync.Mutex
	lastSample            time.Time
	rx, tx                int64
	closeOnce             sync.Once
	closeErr              error
}

func New(dir, assetsDir string, lease platform.ProxyLease) (*Engine, error) {
	dir, err := filepath.Abs(filepath.Join(dir, "engine"))
	if err != nil {
		return nil, err
	}
	assets, err := filepath.Abs(assetsDir)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err = protectDirectory(dir); err != nil {
		return nil, err
	}
	// The parent holds platform.AcquireInstance before opening this directory.
	entries, err := filepath.Glob(filepath.Join(dir, "session-*"))
	if err != nil {
		return nil, err
	}
	for _, path := range entries {
		if err = os.RemoveAll(path); err != nil {
			return nil, errors.New("无法清理上次运行的 VPN 临时文件")
		}
	}
	return &Engine{dir: dir, assets: assets, proxyLease: lease, status: Status{Phase: "stopped", LastError: lease.ReviewMessage()}}, nil
}
func (e *Engine) Status() Status {
	e.mu.RLock()
	defer e.mu.RUnlock()
	st := e.status
	if st.Running && e.active != nil && e.active.ended() {
		// The watcher may still be draining final traffic or waiting for
		// the lifecycle lock. Do not keep reporting its old exit as live.
		st.clearProbe("session_ended")
		st.Running, st.SystemProxy, st.TUN = false, false, false
		st.Phase = "failed"
		return st
	}
	if !st.Running || st.Health == "" {
		return st
	}
	switch {
	case e.networkUnavailable:
		st.clearProbe("network_unavailable")
	case e.active != nil && e.active.relaySlot != nil && (e.active.verifiedRelay == nil || e.active.relaySlot.Load() != e.active.verifiedRelay):
		st.clearProbe("relay_reconnecting")
		st.Health = HealthDegraded
	case e.active != nil && e.active.bypassed:
		st.clearProbe("route_unknown")
	case e.active != nil && e.active.tunPortsLost:
		st.clearProbe("tun_ports_unverified")
		st.Health = HealthDegraded
	case e.active != nil && (e.active.changing.Load() != 0 || e.active.proofEpoch != e.pathHints.Load()):
		st.clearProbe("route_changed")
	case (st.Health == HealthHealthy || st.Health == HealthUnreachable && !localFailure(st.Evidence.Reason)) && e.active != nil && !e.active.routeCurrent(time.Now()):
		st.clearProbe("route_unknown")
	case st.Health == HealthChecking:
		st.clearProbe("checking")
	case e.active == nil || e.active.ctx.Err() != nil || !st.freshProbe(time.Now().UTC()):
		st.clearProbe("expired")
		st.Health = HealthDegraded
	default:
		st.ExitVerified = st.Health == HealthHealthy
	}
	return st
}

// READY comes from the service core, not the desktop core. Stop waiting
// if either local dependency has already died during driver setup.
func (s *session) attachTUN(start func(context.Context) error, ownsPorts func() bool) error {
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	go func() {
		select {
		case <-s.process.done:
			cancel()
		case <-s.bridgeDone:
			cancel()
		case <-ctx.Done():
		}
	}()
	if err := start(ctx); err != nil {
		return err
	}
	if ctx.Err() != nil || s.ended() || !ownsPorts() {
		return errors.New("TUN 就绪时核心、中继或本地端口已失效")
	}
	return nil
}

func (s *session) ended() bool {
	var core, tun <-chan struct{}
	if s.process != nil {
		core = s.process.done
	}
	if s.tun != nil {
		tun = s.tun.Done()
	}
	select {
	case <-core:
	case <-tun:
	case <-s.bridgeDone:
	default:
		return false
	}
	return true
}

func (st Status) freshProbe(now time.Time) bool {
	// Wall time includes sleep. A recent result can still belong to the last session.
	checked := st.Evidence.CheckedAt
	if checked.Before(st.StartedAt) || checked.After(now) || now.Sub(checked) >= time.Minute {
		return false
	}
	return st.Health != HealthHealthy ||
		(st.Evidence.Exit == "verified" && st.ExitIP != "" && st.LastVerifiedAt.Equal(checked))
}

// RedialBridge proactively restarts an active SSH relay process while preserving its local UDP port.
func (e *Engine) RedialBridge() {
	e.mu.RLock()
	s := e.active
	e.mu.RUnlock()
	if s != nil && s.bridgeRedial != nil {
		s.bridgeRedial()
	}
}

func pinSSHRelayForTUN(ctx context.Context, cfg relayConfig) (relayConfig, []string, error) {
	cleanHost := strings.Trim(strings.TrimSpace(cfg.Host), "[]")
	if ip, err := netip.ParseAddr(cleanHost); err == nil {
		ip = ip.Unmap()
		return cfg, []string{ip.String()}, nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := lookupRelayIPAddrs(lookupCtx, cleanHost)
	if err != nil {
		return relayConfig{}, nil, fmt.Errorf("TUN 模式下无法解析 SSH 中继域名「%s」，已阻止启动以防路由自环，请检查网络或 DNS 后重试: %w", cleanHost, err)
	}
	var pinnedV4, pinnedV6 string
	for _, item := range ips {
		addr, ok := netip.AddrFromSlice(item.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		s := addr.String()
		if addr.Is4() && pinnedV4 == "" {
			pinnedV4 = s
		} else if addr.Is6() && pinnedV6 == "" {
			pinnedV6 = s
		}
	}
	pinnedIP := pinnedV4
	if pinnedIP == "" {
		pinnedIP = pinnedV6
	}
	if pinnedIP == "" {
		return relayConfig{}, nil, fmt.Errorf("TUN 模式下无法解析 SSH 中继域名「%s」，已阻止启动以防路由自环，请检查网络或 DNS 后重试", cleanHost)
	}
	pinned := cfg
	pinned.Host = pinnedIP
	pinned.HostKeyAlias = cleanHost
	return pinned, []string{pinnedIP}, nil
}

// SetStatsCallback receives positive byte deltas (download, upload); keep the callback nonblocking.
func (e *Engine) SetStatsCallback(f func(id string, rxDelta, txDelta int64)) {
	e.mu.Lock()
	e.stats = f
	e.mu.Unlock()
}

// Revoke the new permission, but leave the active receipt intact for
// normal restoration when rolling back a failed settings save.
func (e *Engine) CancelProxyConsent() error {
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	return e.proxyLease.BlockAuto()
}

// A competing proxy can select a port while Mihomo is starting.
func checkProxyPorts(needed []int) error {
	ports, err := platform.SystemProxyPorts()
	if err != nil {
		return err
	}
	for _, port := range ports {
		if slices.Contains(needed, port) {
			return fmt.Errorf("系统代理已在启动期间选用本地端口 %d，已停止启动", port)
		}
	}
	return nil
}

// Ask for a specific private port only after checking exclusions. Binding
// port zero first would temporarily occupy an idle third-party proxy port.
func privateListener(reserved map[int]bool, bind func(string, string) (net.Listener, error)) (net.Listener, error) {
	for range 16 {
		port := 49152 + randv2.IntN(1<<14)
		if !reserved[port] {
			if l, err := bind("tcp4", loopback(port)); err == nil {
				reserved[port] = true
				return l, nil
			}
		}
	}
	return nil, errors.New("无法分配本地端口")
}

func (e *Engine) Start(raw []byte, opts profiles.Options) error {
	return e.StartWithProxyConsent(raw, opts, false)
}
func (e *Engine) StartWithProxyConsent(raw []byte, opts profiles.Options, explicit bool) (err error) {
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	var consent *platform.ProxyConsent
	if explicit && opts.SystemProxyEnabled && !e.Status().SystemProxy {
		consent = platform.CaptureProxyConsent()
	}
	proxyPorts, err := platform.SystemProxyPorts()
	if err != nil {
		return err
	}
	token := make([]byte, 32)
	if _, err = rand.Read(token); err != nil {
		return err
	}
	opts.ControllerSecret = hex.EncodeToString(token)
	// Reserve distinct private ports and exclude the user's explicit listeners.
	reserved := map[int]bool{opts.MixedPort: true, opts.HTTPPort: true, opts.SocksPort: true}
	for _, port := range proxyPorts {
		reserved[port] = true
	}
	var ports []net.Listener
	defer func() {
		for _, l := range ports {
			l.Close()
		}
	}()
	reserve := func() (int, error) {
		l, err := privateListener(reserved, net.Listen)
		if err != nil {
			return 0, err
		}
		ports = append(ports, l)
		return l.Addr().(*net.TCPAddr).Port, nil
	}
	controlPort, err := reserve()
	if err != nil {
		return err
	}
	opts.ControllerAddr = loopback(controlPort)
	opts.ProbePort, err = reserve()
	if err != nil {
		return err
	}
	tunPort, dnsPort := 0, 0
	if opts.TunEnabled {
		tunPort, err = reserve()
		if err != nil {
			return err
		}
		dnsPort, err = reserve()
		if err != nil {
			return err
		}
	}
	exe := filepath.Join(e.assets, "mihomo.exe")
	if !regularFile(exe) {
		return errors.New("安装目录缺少 assets/mihomo.exe")
	}
	rawSum := sha256.Sum256(raw)
	contentHash := hex.EncodeToString(rawSum[:])
	profileID := opts.ProfileID
	if profileID == "" {
		profileID = contentHash
	}
	opts.GeoIPDat = e.hasGeoIPDat()
	var savedSelections map[string]string
	if e.dir != "" {
		e.preferencesMu.Lock()
		loaded, selErr := e.OfflineSelections(profileID)
		e.preferencesMu.Unlock()
		if selErr == nil && len(loaded) > 0 {
			savedSelections = loaded
		}
	}
	if len(opts.SavedGroupSelections) > 0 {
		merged := make(map[string]string, len(savedSelections)+len(opts.SavedGroupSelections))
		for k, v := range savedSelections {
			merged[k] = v
		}
		for k, v := range opts.SavedGroupSelections {
			merged[k] = v
		}
		savedSelections = merged
	}
	if len(savedSelections) > 0 {
		opts.SavedGroupSelections = savedSelections
	}
	result, err := profiles.Compile(raw, opts)
	if err != nil {
		return err
	}
	defer func() { clear(result.Config) }()
	var rules tunRulePlan
	if opts.TunEnabled {
		rules, err = planTUNRules(result.Rules)
		if err != nil {
			return err
		}
		if err = platform.CheckTUNService(); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{
		ctx:            ctx,
		cancel:         cancel,
		primary:        result.PrimaryGroup,
		watchRoute:     true,
		proofEpoch:     e.pathHints.Load(),
		probe:          opts.ProbePort,
		profile:        profileID,
		isSubscription: result.Format == "clash",
		routeRoot:      result.PrimaryGroup,
		contentHash:    contentHash,
	}
	defer func() {
		if err != nil {
			cleanupErr := s.close()
			err = errors.Join(err, cleanupErr)
			e.mu.Lock()
			if e.active == nil {
				e.status = Status{Phase: "failed", LastError: err.Error()}
			}
			e.mu.Unlock()
		}
	}()
	if opts.Mode == "global" || opts.Mode == "all" {
		s.routeRoot = "GLOBAL"
	}
	if !validItem(s.primary) {
		return errors.New("无法确认主代理组")
	}
	if !s.isSubscription {
		savedSelections = nil
	}
	s.dir, err = os.MkdirTemp(e.dir, "session-")
	if err != nil {
		return err
	}
	if err = protectDirectory(s.dir); err != nil {
		return err
	}
	if err = e.prepareGeo(s.dir); err != nil {
		return err
	}
	// Validate and seed subscriptions in the new private directory before releasing
	// the previous policy. A bridge-backed WireGuard node has no rule providers.
	if result.Bridge == nil {
		if err = result.ActivateProviders(ctx, s.dir); err != nil {
			return err
		}
	}
	if err = e.stopLocked(); err != nil {
		return err
	}
	// Reconcile Mihomo's persisted store-selected cache.db after the previous session has flushed it.
	var cacheOwner string
	if s.isSubscription {
		cacheOwner = selectedCacheOwnerToken(s.profile, result.PrimaryGroup, s.contentHash, savedSelections)
	}
	if err = reconcileSelectedCache(e.dir, cacheOwner); err != nil {
		return err
	}
	if cacheOwner != "" {
		s.cacheDir = e.dir
		s.cacheOwner = cacheOwner
		if err = seedSessionSelectedCache(e.dir, s.dir, cacheOwner); err != nil {
			return err
		}
	}
	e.mu.Lock()
	e.status = Status{Phase: "starting"}
	e.mu.Unlock()
	var excludes []string
	var bridgeMode string
	if plan := result.Bridge; plan != nil {
		var endpoint string
		bridgeMode = plan.Mode
		switch plan.Mode {
		case "udp-pin":
			endpoint, s.bridgeDone, s.bridgeStop, err = setupUDPPinBridge(ctx, plan.RemoteEndpoint, plan.ListenPort)
			if err == nil {
				if ip, parseErr := netip.ParseAddrPort(plan.RemoteEndpoint); parseErr == nil {
					excludes = append(excludes, ip.Addr().String())
				} else if opts.TunEnabled {
					if host, _, splitErr := net.SplitHostPort(plan.RemoteEndpoint); splitErr == nil {
						if ips, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, host); lookupErr == nil {
							for _, resolved := range ips {
								excludes = append(excludes, resolved.IP.String())
							}
						}
					}
				}
			}
		case "ssh":
			var cfg relayConfig
			cfg, err = e.relayCredentials(s.dir, plan)
			if err == nil && opts.TunEnabled {
				var sshExcludes []string
				cfg, sshExcludes, err = pinSSHRelayForTUN(ctx, cfg)
				excludes = append(excludes, sshExcludes...)
			}
			if err == nil {
				var handle *relayHandle
				handle, err = setupRelayHandle(ctx, cfg, relayOptions{})
				if err == nil {
					endpoint = handle.Endpoint()
					s.bridgeDone = handle.Done()
					s.bridgeStop = handle.Stop
					s.relaySlot = handle.active
					s.bridgeRedial = handle.Redial
				}
			}
			// Keep identity/known_hosts inside ACL-protected s.dir while the session is alive so
			// SSH backoff reconnect and Redial() can authenticate; s.close() removes s.dir after stop.
		default:
			return errors.New("未知中继模式")
		}
		if err != nil {
			return err
		}
		ap, err := netip.ParseAddrPort(endpoint)
		if err != nil {
			return err
		}
		opts.BridgePort = int(ap.Port())
		clear(result.Config)
		result, err = profiles.Compile(raw, opts)
		if err != nil {
			return err
		}
		if err = result.ActivateProviders(ctx, s.dir); err != nil {
			return err
		}
	}
	s.providerErrors = result.ProviderErrors
	data := result.Config
	var tunPolicy platform.TUNPolicy
	var uplink uint64
	if opts.TunEnabled {
		var iface string
		iface, uplink, err = platform.TUNInterface()
		if err != nil {
			return err
		}
		data, tunPolicy, err = rules.config(data, iface, tunPort, dnsPort, reserve)
		if err != nil {
			return err
		}
		defer clear(data)
	}
	config := filepath.Join(s.dir, "config.yaml")
	if err = os.WriteFile(config, data, 0600); err != nil {
		return err
	}
	// Re-read after handing back our previous lease and before binding any
	// configured port. A dead proxy may still be configured in WinINet.
	proxyPorts, err = platform.SystemProxyPorts()
	if err != nil {
		return err
	}
	for _, l := range ports {
		if slices.Contains(proxyPorts, l.Addr().(*net.TCPAddr).Port) {
			return errors.New("内部监听与系统代理端口冲突")
		}
		l.Close()
	}
	ports = nil
	if opts.ProxyEnabled {
		for _, port := range []int{opts.MixedPort, opts.HTTPPort, opts.SocksPort} {
			if port == 0 {
				continue
			}
			if slices.Contains(proxyPorts, port) {
				return fmt.Errorf("端口 %d 已由 Windows 系统代理指定，请更换本地端口", port)
			}
			l, bindErr := net.Listen("tcp4", loopback(port))
			if bindErr != nil {
				return fmt.Errorf("本地端口 %d 已被占用", port)
			}
			l.Close()
		}
	}
	s.process, err = startChild(exe, []string{"-d", s.dir, "-f", config}, [3]*os.File{})
	if err != nil {
		return fmt.Errorf("启动 Mihomo: %w", err)
	}
	s.control = newController(opts.ControllerAddr, opts.ControllerSecret, s.process)
	if err = awaitReady(s); err != nil {
		return err
	}
	needed := []int{opts.ProbePort, tunPort, dnsPort, controlPort}
	if opts.ProxyEnabled {
		needed = append(needed, opts.HTTPPort, opts.MixedPort, opts.SocksPort)
	}
	needed = append(needed, tunPolicy.Ports...)
	if err = verifyListeners(s, needed); err != nil {
		return err
	}
	if err = checkProxyPorts(needed); err != nil {
		return err
	}
	if err = os.Remove(config); err != nil {
		return errors.New("清理临时配置失败")
	}
	if s.routeRoot == "GLOBAL" {
		if err = s.control.selectProxy(ctx, "GLOBAL", s.primary); err != nil {
			return err
		}
	}
	pendingChoices, err := e.replaySelections(s)
	if err != nil {
		return err
	}
	if opts.TunEnabled {
		if err = awaitRuleProviders(s, result.RequiredRuleProviders); err != nil {
			return err
		}
		result.ConfirmProviderStartup()
		udpPorts := append([]int{dnsPort, tunPort}, tunPolicy.Ports...)
		if err = awaitUDP(ctx, s.process, udpPorts); err != nil {
			return err
		}
		s.tunPorts = udpPorts
		err = s.attachTUN(func(handshake context.Context) error {
			tun, startErr := platform.StartTUN(handshake, tunPort, excludes, dnsPort, tunPolicy)
			s.tun = tun
			return startErr
		}, s.ownsTUNPorts)
		if err != nil {
			return err
		}
	}
	if opts.SystemProxyEnabled {
		p := opts.MixedPort
		if p == 0 {
			p = opts.HTTPPort
		}
		if !opts.ProxyEnabled || p == 0 {
			return errors.New("系统代理需要启用 HTTP 或混合端口")
		}
		s.systemPort = p
		s.restoreProxy = func() error {
			s.proxyMu.Lock()
			defer s.proxyMu.Unlock()
			if s.withdrawn {
				e.proxyLease.Withdraw()
			}
			return e.proxyLease.Restore()
		}
		if err = e.proxyLease.Apply(loopback(p), consent, needed...); errors.Is(err, platform.ErrProxyYielded) {
			// The setter may have completed before another manager took over.
			// Keep the owner-checked cleanup callback through child exit.
			s.systemPort = 0
			err = nil
		} else if err != nil {
			return err
		}
	}
	if s.systemPort == 0 {
		if err = checkProxyPorts(needed); err != nil {
			return err
		}
	}
	if s.ended() {
		return errors.New("线路在启动完成前已退出")
	}
	status := Status{TUNUplink: uplink, Phase: "connected", Running: true, Health: HealthChecking, StartedAt: time.Now(), Mode: opts.Mode, PrimaryGroup: s.primary, Bridge: bridgeMode, TUN: s.tun != nil}
	if opts.ProxyEnabled {
		status.MixedPort, status.HTTPPort, status.SocksPort = opts.MixedPort, opts.HTTPPort, opts.SocksPort
	}
	e.mu.Lock()
	s.lastSample = status.StartedAt
	e.active = s
	e.status = status
	e.mu.Unlock()
	go e.watch(s)
	if pendingChoices {
		go e.replayWhenProvidersLoad(s)
	}
	go e.monitor(s)
	return nil
}

func regularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}
func loopback(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }
func (e *Engine) hasGeoIPDat() bool {
	e.geoMu.Lock()
	defer e.geoMu.Unlock()
	custom := filepath.Join(e.dir, "GeoData")
	if !regularFile(filepath.Join(custom, "geosite.dat")) {
		custom = filepath.Join(e.dir, "GeoData.previous")
	}
	return regularFile(filepath.Join(custom, "geoip.dat")) || regularFile(filepath.Join(e.assets, "GeoData", "geoip.dat"))
}

func (e *Engine) prepareGeo(dir string) error {
	e.geoMu.Lock()
	defer e.geoMu.Unlock()
	custom := filepath.Join(e.dir, "GeoData")
	if !regularFile(filepath.Join(custom, "geosite.dat")) {
		custom = filepath.Join(e.dir, "GeoData.previous")
	}
	buf := make([]byte, 256<<10)
	for _, name := range []string{"country.mmdb", "geoip.metadb", "geosite.dat", "geoip.dat"} {
		src := filepath.Join(e.assets, "GeoData", name)
		if regularFile(filepath.Join(custom, name)) {
			src = filepath.Join(custom, name)
		}
		if !regularFile(src) {
			if name == "geoip.dat" {
				continue
			}
			return fmt.Errorf("安装目录缺少 GeoData/%s", name)
		}
		dst := filepath.Join(dir, name)
		// Always create a private copy so Windows mmap/read handles in Mihomo never lock
		// shared GeoData directories during live UpdateGeoData() rename/removal.
		if err := copyFileBuffered(src, dst, buf); err != nil {
			return err
		}
	}
	return nil
}

func copyFileBuffered(src, dst string, buf []byte) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = io.CopyBuffer(out, in, buf)
	return errors.Join(err, out.Close())
}
func awaitReady(s *session) error {
	ctx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		var v struct{ Version string }
		if s.control.get(ctx, "/version", &v) == nil && v.Version != "" {
			// Never use the simplified rules with a stock core that can
			// silently reuse a DIRECT association for another target.
			if v.Version != "v1.19.34-yg.4" {
				return errors.New("内置核心版本不匹配，无法确认 UDP 分流保护")
			}
			return nil
		}
		select {
		case <-s.process.done:
			return errors.New("Mihomo 启动失败，请检查配置、监听端口和 GeoData")
		case <-s.bridgeDone:
			return errors.New("中继已退出")
		case <-ctx.Done():
			return errors.New("等待本地控制器超时")
		case <-tick.C:
		}
	}
}

// A lost RPC reply cannot prove that the old path survived the operation.
func (e *Engine) changingSelection(s *session) func() {
	s.changing.Add(1)
	return func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if s.changing.Add(-1) == 0 {
			e.requestProbeLocked(s, probeSelection)
		}
	}
}

// SelectProxy switches a live Mihomo selector group, closes only stale connections
// routed through that group, persists the choice, and refreshes latency/exit probes.
func (e *Engine) SelectProxy(ctx context.Context, group, proxy string) error {
	return e.selectProxy(ctx, group, proxy, "")
}

func (e *Engine) selectProxy(ctx context.Context, group, proxy, profileID string) error {
	if !validItem(group) || !validItem(proxy) {
		return bad("无效的策略组或代理名")
	}
	e.mu.RLock()
	s := e.active
	e.mu.RUnlock()
	if s == nil {
		return apiError{409, "请先连接节点"}
	}
	if profileID != "" && s.profile != profileID {
		return apiError{409, "线路已切换，请刷新"}
	}
	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	unlink := context.AfterFunc(s.ctx, cancel)
	defer unlink()

	// Serialize selection RPC + persistence per session so concurrent switches on the
	// same group never persist an older choice over a newer live Mihomo selection,
	// while keeping e.preferencesMu out of the network RPC path.
	s.selectMu.Lock()
	defer s.selectMu.Unlock()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	// A snapshot taken after the switch can also contain new QUIC and probe connections.
	ids, _ := s.control.groupConnections(reqCtx, []string{group})
	defer e.changingSelection(s)()
	if err := s.control.selectProxy(reqCtx, group, proxy); err != nil {
		// The controller may have applied the choice before the reply was lost.
		s.cacheOwner = ""
		return err
	}
	_ = s.control.closeIDs(reqCtx, ids)
	var saveErr error
	if e.dir != "" {
		e.preferencesMu.Lock()
		var updated map[string]string
		updated, saveErr = e.saveChoiceAndReturn(s.profile, group, proxy)
		// Once a choice is uncertain, another group's save cannot repair this DB.
		if saveErr != nil {
			s.cacheOwner = ""
		} else if s.cacheOwner != "" {
			s.cacheOwner = selectedCacheOwnerToken(s.profile, s.primary, s.contentHash, updated)
		}
		e.preferencesMu.Unlock()
	}
	if saveErr != nil {
		return errors.New("已切换本次连接，保存策略组选择失败")
	}
	return nil
}

func (s *session) close() error {
	s.closeOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		var err error
		if s.tun != nil {
			err = s.tun.Close()
		}
		// Successful service teardown flushes before STOPPED. The platform owns WinINet cleanup.
		needsFlush := s.tun != nil && err != nil
		if s.process != nil {
			s.process.stop()
			<-s.process.done
		}
		if s.bridgeStop != nil {
			s.bridgeStop()
		}
		// Probe the previous proxy only after our own listeners have released their ports.
		if s.restoreProxy != nil {
			err = errors.Join(err, s.restoreProxy())
		}
		if s.control.client != nil {
			s.control.client.CloseIdleConnections()
		}
		if c := s.probeClient.Load(); c != nil {
			c.CloseIdleConnections()
		}
		// Persist Mihomo's updated cache.db after Mihomo releases its bbolt file lock.
		s.persistSelectedCache()
		if needsFlush {
			_ = flushDNSCache()
		}
		if s.dir != "" {
			err = errors.Join(err, os.RemoveAll(s.dir))
		}
		s.closeErr = err
	})
	return s.closeErr
}
func (e *Engine) Stop() error {
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	if err := e.stopLocked(); err != nil {
		return err
	}
	// A deliberate stop ends the authority to reclaim a previous manager.
	e.proxyLease.Reset()
	return nil
}
func (e *Engine) stopLocked() error {
	e.mu.RLock()
	s := e.active
	e.mu.RUnlock()
	if s == nil {
		return e.proxyLease.Restore()
	}
	e.sample(s)
	e.mu.Lock()
	e.active = nil
	e.status.Phase = "stopped"
	e.status.Running = false
	e.status.Health, e.status.ExitIP, e.status.LatencyMS = "", "", 0
	e.status.Evidence, e.status.LastVerifiedAt = ProbeEvidence{}, time.Time{}
	e.status.RXRate = 0
	e.status.TXRate = 0
	e.status.SystemProxy = false
	e.status.TUN = false
	e.status.TUNUplink = 0
	e.mu.Unlock()
	err := s.close()
	if warning := e.proxyLease.ReviewMessage(); warning != "" {
		e.mu.Lock()
		e.status.LastError = warning
		e.mu.Unlock()
	}
	return err
}
func (e *Engine) showProxy(s *session, owned, bypassed bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.active != s {
		return
	}
	// The endpoint can still belong to us while a protocol bypasses it.
	// Retain the switch for explicit disconnect, but require new proof
	// after coverage returns.
	if owned && !bypassed && (s.bypassed || !e.status.SystemProxy && e.status.Health == HealthHealthy) {
		e.requestProbeLocked(s, probeSelection)
	}
	s.bypassed = bypassed
	e.status.SystemProxy = owned
}

// An explicit handoff ends this watch. An inconclusive lookup immediately
// removes the positive indication, but needs a second miss before teardown.
func (e *Engine) checkProxy(s *session) (owned, yielded bool) {
	s.proxyMu.Lock()
	defer s.proxyMu.Unlock()
	endpoint := loopback(s.systemPort)
	live, err := platform.ProxyActive(endpoint)
	if live && err == nil || errors.Is(err, platform.ErrProxyBypassed) {
		if ours, lookup := ownsListener(s.systemPort, s.process.pid); lookup != nil || !ours {
			e.showProxy(s, false, false)
			return false, false
		}
		// The listener lookup may outlast the settings it was checking.
		live, err = platform.ProxyActive(endpoint)
	}
	if errors.Is(err, platform.ErrProxyBypassed) {
		// Keep observing the same endpoint. Removing an exception must not
		// require us to write anything or grant a stale exit proof.
		e.showProxy(s, true, true)
		return true, false
	}
	if err == nil && !live {
		s.withdrawn, yielded = true, true
	}
	owned = live && err == nil
	e.showProxy(s, owned, false)
	return
}

func (e *Engine) relinquishProxy(s *session) error {
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	if s.ctx.Err() != nil {
		return nil
	}
	return e.proxyLease.Relinquish(loopback(s.systemPort))
}

func (e *Engine) rearmProxy(s *session) error {
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	if s.ctx.Err() != nil {
		return platform.ErrProxyYielded
	}
	e.showProxy(s, false, false)
	err := platform.RecoverProxyWatchdog(loopback(s.systemPort))
	if err == nil {
		if _, yielded := e.checkProxy(s); yielded {
			err = platform.ErrProxyYielded
		}
	}
	if errors.Is(err, platform.ErrProxyYielded) {
		if cleanup := e.proxyLease.Relinquish(loopback(s.systemPort)); cleanup != nil {
			return cleanup
		}
	}
	return err
}

func (e *Engine) watch(s *session) {
	reason := e.waitForFailure(s)
	if reason == "" {
		return
	}
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	e.mu.RLock()
	active := e.active
	e.mu.RUnlock()
	if active != s {
		return
	}
	if err := e.stopLocked(); err != nil {
		reason += "，恢复网络设置失败"
	}
	e.mu.Lock()
	e.status.Phase = "failed"
	e.status.LastError = reason
	e.mu.Unlock()
}

func (e *Engine) waitForFailure(s *session) string {
	var tunDone <-chan struct{}
	if s.tun != nil {
		tunDone = s.tun.Done()
	}
	var check <-chan time.Time
	var tick *time.Ticker
	var guard, changes, initial <-chan struct{}
	var stopChanges context.CancelFunc
	if len(s.tunPorts) > 0 || s.restoreProxy != nil && s.systemPort > 0 {
		tick = time.NewTicker(5 * time.Second)
		defer tick.Stop()
		check = tick.C
		if s.restoreProxy != nil && s.systemPort > 0 {
			var ctx context.Context
			ctx, stopChanges = context.WithCancel(s.ctx)
			defer stopChanges()
			changes = platform.ProxyChanges(ctx)
			guard = platform.ProxyWatchDone()
			// Publish ownership only after subscribing and verifying both sides.
			ready := make(chan struct{})
			close(ready)
			initial = ready
		}
	}
	misses := 0
	for {
		timed := false
		select {
		case <-guard:
			guard = nil
			err := e.rearmProxy(s)
			switch {
			case errors.Is(err, platform.ErrProxyYielded):
				tick.Stop()
				stopChanges()
				check, changes, initial = nil, nil, nil
			case err != nil:
				return "系统代理守护已停止"
			default:
				guard = platform.ProxyWatchDone()
			}
			continue
		case <-initial:
			initial = nil
		case <-changes:
		case <-check:
			timed = true
			if len(s.tunPorts) > 0 {
				if e.checkTUNPorts(s) {
					misses = 0
					continue
				}
				misses++
				if misses >= 2 {
					return "TUN 的本地 DNS 或 SOCKS 监听已失效"
				}
				continue
			}
		case <-s.ctx.Done():
			return ""
		case <-s.process.done:
			return "Mihomo 意外退出"
		case <-s.bridgeDone:
			return "中继意外退出"
		case <-tunDone:
			return "TUN 服务已断开"
		}
		owned, yielded := e.checkProxy(s)
		switch {
		case yielded:
			if e.relinquishProxy(s) != nil {
				return "无法撤销系统代理恢复授权"
			}
			tick.Stop()
			stopChanges()
			check, guard, changes, initial = nil, nil, nil, nil
		case owned:
			misses = 0
		case timed:
			misses++
			if misses >= 2 {
				return "系统代理或监听端口无法核实"
			}
		}
	}
}
