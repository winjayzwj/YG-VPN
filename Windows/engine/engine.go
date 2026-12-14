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
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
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

	networkUnavailable bool
	networkPath        string
	probeMu            sync.Mutex // A canceled session can still be draining its last request.
}
type session struct {
	ctx                   context.Context
	cancel                context.CancelFunc
	dir, profile, primary string
	isSubscription        bool
	groups                []string
	global                bool
	contentHash           string
	cacheDir              string
	cacheMu               sync.Mutex
	cacheOwner            string
	selectMu              sync.Mutex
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
	return &Engine{dir: dir, assets: assets, proxyLease: lease, status: Status{Phase: "stopped"}}, nil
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
	case e.active != nil && e.active.tunPortsLost:
		st.clearProbe("tun_ports_unverified")
		st.Health = HealthDegraded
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
		for i := 0; i < 16; i++ {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				return 0, err
			}
			p := l.Addr().(*net.TCPAddr).Port
			ports = append(ports, l)
			if !reserved[p] {
				reserved[p] = true
				return p, nil
			}
		}
		return 0, errors.New("无法分配本地端口")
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
		probe:          opts.ProbePort,
		profile:        profileID,
		isSubscription: result.Format == "clash",
		groups:         result.Groups,
		global:         opts.Mode == "global" || opts.Mode == "all",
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
	needed := []int{opts.ProbePort, tunPort, dnsPort}
	if opts.ProxyEnabled {
		needed = append(needed, opts.HTTPPort, opts.MixedPort, opts.SocksPort)
	}
	needed = append(needed, tunPolicy.Ports...)
	if err = verifyListeners(s, needed); err != nil {
		return err
	}
	if err = os.Remove(config); err != nil {
		return errors.New("清理临时配置失败")
	}
	if opts.Mode == "all" || opts.Mode == "global" {
		if err = s.control.selectProxy(ctx, "GLOBAL", s.primary); err != nil {
			return err
		}
	}
	pendingChoices, err := e.replaySelections(s, false)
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
		s.restoreProxy = e.proxyLease.Restore
		if err = e.proxyLease.Apply(loopback(p), consent, needed...); errors.Is(err, platform.ErrProxyYielded) {
			s.restoreProxy = nil
			err = nil
		} else if err != nil {
			return err
		}
	}
	if s.ended() {
		return errors.New("线路在启动完成前已退出")
	}
	status := Status{TUNUplink: uplink, Phase: "connected", Running: true, Health: HealthChecking, StartedAt: time.Now(), Mode: opts.Mode, PrimaryGroup: s.primary, Bridge: bridgeMode, SystemProxy: s.restoreProxy != nil, TUN: s.tun != nil}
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
			if v.Version != "v1.19.34-yg.1" {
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
	if err := s.control.selectProxy(reqCtx, group, proxy); err != nil {
		return err
	}
	e.requestProbe(s, probeSelection)
	// Close only connections traversing this group so old-IP HTTP/2 & QUIC pools reset
	// immediately without tearing down unrelated sessions in other groups.
	_ = s.control.CloseGroupConnections(reqCtx, group)
	var saveErr error
	if e.dir != "" {
		e.preferencesMu.Lock()
		var updated map[string]string
		updated, saveErr = e.saveChoiceAndReturn(s.profile, group, proxy)
		if saveErr == nil && s.isSubscription {
			nextOwner := selectedCacheOwnerToken(s.profile, s.primary, s.contentHash, updated)
			s.cacheMu.Lock()
			s.cacheOwner = nextOwner
			s.cacheMu.Unlock()
			if s.cacheDir != "" {
				_ = writeFileAtomic(filepath.Join(s.cacheDir, selectedCacheOwnerFile), []byte(nextOwner), 0600)
			}
			if s.dir != "" {
				_ = writeFileAtomic(filepath.Join(s.dir, selectedCacheOwnerFile), []byte(nextOwner), 0600)
			}
		}
		e.preferencesMu.Unlock()
	}
	if saveErr != nil {
		return errors.New("已切换本次连接，保存策略组选择失败")
	}
	return nil
}

func selectedCacheOwnerToken(profileID, primaryGroup, contentHash string, selections map[string]string) string {
	if profileID == "" {
		return ""
	}
	keys := make([]string, 0, len(selections))
	for k, v := range selections {
		if k != "" && v != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(profileID)
	b.WriteByte('\n')
	b.WriteString(primaryGroup)
	b.WriteByte('\n')
	b.WriteString(contentHash)
	for _, k := range keys {
		b.WriteByte('\n')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(selections[k])
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Chmod(perm)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func copyFileAtomic(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".cache-")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err = io.Copy(tmp, in); err == nil {
		err = tmp.Chmod(perm)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmpPath, dst)
}

// reconcileSelectedCache keeps dir/cache.db only when ownerToken is non-empty and
// matches dir/.selected-cache-owner; otherwise it removes stale cache.db and updates
// (or clears) the marker file before Mihomo launches.
func reconcileSelectedCache(dir, ownerToken string) error {
	ownerPath := filepath.Join(dir, selectedCacheOwnerFile)
	cachePath := filepath.Join(dir, mihomoCacheDBFile)
	if ownerToken == "" {
		return errors.Join(removeIfExists(cachePath), removeIfExists(ownerPath))
	}
	existing, err := os.ReadFile(ownerPath)
	sameOwner := err == nil && strings.TrimSpace(string(existing)) == ownerToken
	if !sameOwner {
		if rmErr := removeIfExists(cachePath); rmErr != nil {
			return rmErr
		}
	}
	return writeFileAtomic(ownerPath, []byte(ownerToken), 0600)
}

func seedSessionSelectedCache(cacheDir, sessionDir, ownerToken string) error {
	if ownerToken == "" {
		return nil
	}
	if err := writeFileAtomic(filepath.Join(sessionDir, selectedCacheOwnerFile), []byte(ownerToken), 0600); err != nil {
		return err
	}
	src := filepath.Join(cacheDir, mihomoCacheDBFile)
	if !regularFile(src) {
		return nil
	}
	return copyFileAtomic(src, filepath.Join(sessionDir, mihomoCacheDBFile), 0600)
}

func (s *session) persistSelectedCache() {
	s.cacheMu.Lock()
	owner := s.cacheOwner
	s.cacheMu.Unlock()
	if owner == "" || s.cacheDir == "" || s.dir == "" {
		return
	}
	src := filepath.Join(s.dir, mihomoCacheDBFile)
	if !regularFile(src) {
		return
	}
	_ = copyFileAtomic(src, filepath.Join(s.cacheDir, mihomoCacheDBFile), 0600)
	_ = writeFileAtomic(filepath.Join(s.cacheDir, selectedCacheOwnerFile), []byte(owner), 0600)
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
		return platform.RestoreProxy()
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
	return s.close()
}
func (e *Engine) showProxy(s *session, owned bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.active == s {
		e.status.SystemProxy = owned
	}
}

// An explicit handoff ends this watch. An inconclusive lookup immediately
// removes the positive indication, but needs a second miss before teardown.
func (e *Engine) checkProxy(s *session) (owned, yielded bool) {
	live, err := platform.ProxyActive(loopback(s.systemPort))
	if err == nil && live {
		live, err = ownsListener(s.systemPort, s.process.pid)
	} else if err == nil {
		yielded = true
	}
	owned = live && err == nil
	e.showProxy(s, owned)
	return
}

func (e *Engine) rearmProxy(s *session) error {
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	if s.ctx.Err() != nil {
		return platform.ErrProxyYielded
	}
	e.showProxy(s, false)
	err := platform.RecoverProxyWatchdog(loopback(s.systemPort))
	if err == nil {
		e.checkProxy(s)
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
	var guard <-chan struct{}
	if len(s.tunPorts) > 0 || s.restoreProxy != nil && s.systemPort > 0 {
		tick = time.NewTicker(5 * time.Second)
		defer tick.Stop()
		check = tick.C
		if s.restoreProxy != nil {
			guard = platform.ProxyWatchDone()
		}
	}
	misses := 0
	for {
		select {
		case <-guard:
			guard = nil
			err := e.rearmProxy(s)
			switch {
			case errors.Is(err, platform.ErrProxyYielded):
				tick.Stop()
				check = nil
			case err != nil:
				return "系统代理守护已停止"
			default:
				guard = platform.ProxyWatchDone()
			}
		case <-check:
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
			owned, yielded := e.checkProxy(s)
			switch {
			case yielded:
				tick.Stop()
				check, guard = nil, nil
			case owned:
				misses = 0
			default:
				misses++
				if misses >= 2 {
					return "系统代理或监听端口无法核实"
				}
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
	}
}
