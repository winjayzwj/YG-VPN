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
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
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

type Status struct {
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
}

type Engine struct {
	dir, assets   string
	lifecycle     sync.Mutex
	geoMu         sync.Mutex
	updateMu      sync.Mutex
	preferencesMu sync.Mutex
	mu            sync.RWMutex
	active        *session
	status        Status
	stats         func(string, int64, int64)
}
type session struct {
	ctx                   context.Context
	cancel                context.CancelFunc
	dir, profile, primary string
	isSubscription        bool
	contentHash           string
	cacheDir              string
	cacheMu               sync.Mutex
	cacheOwner            string
	control               controller
	providerErrors        func() map[string]string
	probe                 int
	process               *child
	bridgeDone            <-chan struct{}
	bridgeStop            func()
	tun                   *platform.TUNSession
	restoreProxy          func() error
	sampleMu              sync.Mutex
	lastSample            time.Time
	rx, tx                int64
	closeOnce             sync.Once
	closeErr              error
}

func New(dir, assetsDir string) (*Engine, error) {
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
	if err = platform.RestoreProxy(); err != nil {
		return nil, fmt.Errorf("恢复上次运行的系统代理: %w", err)
	}
	return &Engine{dir: dir, assets: assets, status: Status{Phase: "stopped"}}, nil
}
func (e *Engine) Status() Status { e.mu.RLock(); defer e.mu.RUnlock(); return e.status }

// SetStatsCallback receives positive byte deltas (download, upload); keep the callback nonblocking.
func (e *Engine) SetStatsCallback(f func(id string, rxDelta, txDelta int64)) {
	e.mu.Lock()
	e.stats = f
	e.mu.Unlock()
}

func (e *Engine) Start(raw []byte, opts profiles.Options) (err error) {
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	token := make([]byte, 32)
	if _, err = rand.Read(token); err != nil {
		return err
	}
	opts.ControllerSecret = hex.EncodeToString(token)
	// Reserve distinct private ports and exclude the user's explicit listeners.
	reserved := map[int]bool{opts.MixedPort: true, opts.HTTPPort: true, opts.SocksPort: true}
	var ports []io.Closer
	defer func() {
		for _, l := range ports {
			l.Close()
		}
	}()
	reserve := func(withUDP bool) (int, error) {
		var lastErr error
		for i := 0; i < 16; i++ {
			candidate := 0
			if withUDP && i > 0 {
				// Windows can assign consecutive free TCP ports inside an entire
				// UDP exclusion range. Try another unprivileged port independently.
				candidate = 1024 + mathrand.IntN(65536-1024)
			}
			p, sockets, err := holdLoopbackPort(candidate, withUDP)
			if err != nil {
				lastErr = err
				continue
			}
			if reserved[p] {
				for _, socket := range sockets {
					socket.Close()
				}
				continue
			}
			ports = append(ports, sockets...)
			reserved[p] = true
			return p, nil
		}
		return 0, errors.Join(errors.New("无法分配本地端口"), lastErr)
	}
	controlPort, err := reserve(false)
	if err != nil {
		return err
	}
	opts.ControllerAddr = loopback(controlPort)
	opts.ProbePort, err = reserve(false)
	if err != nil {
		return err
	}
	tunPort, dnsPort := 0, 0
	if opts.TunEnabled {
		tunPort, err = reserve(true)
		if err != nil {
			return err
		}
		dnsPort, err = reserve(true)
		if err != nil {
			return err
		}
	}
	preview, err := profiles.Compile(raw, opts)
	if err != nil {
		return err
	}
	clear(preview.Config)
	exe := filepath.Join(e.assets, "mihomo.exe")
	if !regularFile(exe) {
		return errors.New("安装目录缺少 assets/mihomo.exe")
	}
	var rules tunRulePlan
	if opts.TunEnabled {
		rules, err = planTUNRules(preview.Rules)
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	rawSum := sha256.Sum256(raw)
	contentHash := hex.EncodeToString(rawSum[:])
	s := &session{
		ctx:            ctx,
		cancel:         cancel,
		primary:        preview.PrimaryGroup,
		probe:          opts.ProbePort,
		profile:        opts.ProfileID,
		isSubscription: preview.Format == "clash",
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
	if s.profile == "" {
		s.profile = contentHash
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
	opts.GeoIPDat = regularFile(filepath.Join(s.dir, "geoip.dat"))
	var savedSelections map[string]string
	if s.isSubscription {
		e.preferencesMu.Lock()
		loaded, selErr := e.OfflineSelections(s.profile)
		e.preferencesMu.Unlock()
		if selErr == nil && len(loaded) > 0 {
			savedSelections = loaded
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
	}
	// Validate and seed subscriptions in the new private directory before releasing
	// the previous policy. A bridge-backed WireGuard node has no rule providers.
	var result profiles.Result
	prepare := func() error {
		var err error
		result, err = profiles.Compile(raw, opts)
		if err != nil {
			return err
		}
		return result.ActivateProviders(ctx, s.dir)
	}
	defer func() { clear(result.Config) }()
	if preview.Bridge == nil {
		if err = prepare(); err != nil {
			return err
		}
	}
	if err = e.stopLocked(); err != nil {
		return err
	}
	// Reconcile Mihomo's persisted store-selected cache.db after the previous session has flushed it.
	var cacheOwner string
	if s.isSubscription {
		cacheOwner = selectedCacheOwnerToken(s.profile, preview.PrimaryGroup, s.contentHash, savedSelections)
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
	if plan := preview.Bridge; plan != nil {
		var endpoint string
		bridgeMode = plan.Mode
		switch plan.Mode {
		case "udp-pin":
			endpoint, s.bridgeDone, s.bridgeStop, err = setupUDPPinBridge(ctx, plan.RemoteEndpoint, plan.ListenPort)
			if ip, parseErr := netip.ParseAddrPort(plan.RemoteEndpoint); parseErr == nil {
				excludes = append(excludes, ip.Addr().String())
			}
		case "ssh":
			var cfg relayConfig
			cfg, err = e.relayCredentials(s.dir, plan)
			if err == nil && opts.TunEnabled {
				var ips []net.IP
				ips, err = net.LookupIP(cfg.Host)
				for _, ip := range ips {
					excludes = append(excludes, ip.String())
				}
			}
			if err == nil {
				endpoint, s.bridgeDone, s.bridgeStop, err = setupRelay(ctx, cfg)
			}
			if err == nil {
				err = errors.Join(os.Remove(cfg.IdentityFile), os.Remove(cfg.KnownHostsFile))
			}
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
		if err = prepare(); err != nil {
			return err
		}
	}
	s.providerErrors = result.ProviderErrors
	data := result.Config
	var tunPolicy platform.TUNPolicy
	if opts.TunEnabled {
		iface, err := platform.TUNInterface()
		if err != nil {
			return err
		}
		data, tunPolicy, err = rules.config(data, iface, tunPort, dnsPort, func() (int, error) { return reserve(true) })
		if err != nil {
			return err
		}
		defer clear(data)
	}
	config := filepath.Join(s.dir, "config.yaml")
	if err = os.WriteFile(config, data, 0600); err != nil {
		return err
	}
	if opts.ProxyEnabled {
		for _, port := range []int{opts.MixedPort, opts.HTTPPort, opts.SocksPort} {
			if port == 0 {
				continue
			}
			_, sockets, bindErr := holdLoopbackPort(port, port != opts.HTTPPort)
			if bindErr != nil {
				return bindErr
			}
			ports = append(ports, sockets...)
		}
	}
	for _, socket := range ports {
		socket.Close()
	}
	ports = nil
	s.process, err = startChild(exe, s.dir, platform.MihomoArgs(s.dir, config), [3]*os.File{})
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
	pendingChoices, err := e.replaySelections(s)
	if err != nil {
		return err
	}
	if opts.TunEnabled {
		if err = awaitRuleProviders(s, result.RequiredRuleProviders); err != nil {
			return err
		}
		result.ConfirmProviderStartup()
		if !ownedDNS(dnsPort, s.process.pid) {
			return errors.New("Mihomo 未能独占本地 UDP DNS 端口")
		}
		s.tun, err = platform.StartTUN(ctx, tunPort, excludes, dnsPort, tunPolicy)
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
		s.restoreProxy = platform.RestoreProxy
		if err = platform.ApplyProxy(loopback(p), needed...); err != nil {
			return err
		}
	}
	status := Status{Phase: "connected", Running: true, StartedAt: time.Now(), Mode: opts.Mode, PrimaryGroup: s.primary, Bridge: bridgeMode, SystemProxy: s.restoreProxy != nil, TUN: s.tun != nil}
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
func (e *Engine) prepareGeo(dir string) error {
	e.geoMu.Lock()
	defer e.geoMu.Unlock()
	custom := filepath.Join(e.dir, "GeoData")
	if !regularFile(filepath.Join(custom, "geosite.dat")) {
		custom = filepath.Join(e.dir, "GeoData.previous")
	}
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
		// Use a private copy. A process writing its work directory cannot mutate installed assets.
		if err := copyFile(src, dst); err != nil {
			return err
		}
	}
	return nil
}
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}

// Mihomo closes its mixed/SOCKS TCP listener if the same-numbered UDP bind
// fails. Reserve both sides of those listeners until the child is launched.
func holdLoopbackPort(port int, withUDP bool) (int, []io.Closer, error) {
	tcp, err := net.Listen("tcp4", loopback(port))
	if err != nil {
		return 0, nil, fmt.Errorf("本地 TCP 端口不可用: %w", err)
	}
	port = tcp.Addr().(*net.TCPAddr).Port
	sockets := []io.Closer{tcp}
	if withUDP {
		udp, err := net.ListenPacket("udp4", loopback(port))
		if err != nil {
			tcp.Close()
			return 0, nil, fmt.Errorf("本地 UDP 端口不可用: %w", err)
		}
		sockets = append(sockets, udp)
	}
	return port, sockets, nil
}

func awaitReady(s *session) error {
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	readyFile := filepath.Join(s.dir, platform.MihomoReadyFile)
	for {
		_, markerErr := os.Stat(readyFile)
		if markerErr != nil && !os.IsNotExist(markerErr) {
			return markerErr
		}
		var v struct{ Version string }
		if markerErr == nil && s.control.get(ctx, "/version", &v) == nil && v.Version != "" {
			return nil
		}
		select {
		case <-s.process.done:
			return errors.New("Mihomo 启动失败，请检查配置、监听端口和 GeoData")
		case <-s.bridgeDone:
			return errors.New("中继已退出")
		case <-ctx.Done():
			if markerErr != nil {
				return errors.New("等待 Mihomo 完成初始化超时")
			}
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

	e.preferencesMu.Lock()
	if err := s.control.selectProxy(reqCtx, group, proxy); err != nil {
		e.preferencesMu.Unlock()
		return err
	}
	// Close only connections traversing this group so old-IP HTTP/2 & QUIC pools reset
	// immediately without tearing down unrelated sessions in other groups.
	_ = s.control.CloseGroupConnections(reqCtx, group)
	var saveErr error
	if e.dir != "" {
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
	}
	e.preferencesMu.Unlock()
	if saveErr != nil {
		return errors.New("已切换本次连接，保存策略组选择失败")
	}
	go e.probe(s)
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
	return copyFile(src, filepath.Join(sessionDir, mihomoCacheDBFile))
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
		hadRuntime := s.process != nil || s.tun != nil || s.restoreProxy != nil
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
		// Persist Mihomo's updated cache.db after Mihomo releases its bbolt file lock.
		s.persistSelectedCache()
		if hadRuntime {
			_ = flushDNSCache()
		}
		if s.dir != "" {
			err = errors.Join(err, os.RemoveAll(s.dir))
		}
		s.closeErr = err
	})
	return s.closeErr
}
func (e *Engine) Stop() error { e.lifecycle.Lock(); defer e.lifecycle.Unlock(); return e.stopLocked() }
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
	e.status.RXRate = 0
	e.status.TXRate = 0
	e.status.SystemProxy = false
	e.status.TUN = false
	e.mu.Unlock()
	return s.close()
}
func (e *Engine) watch(s *session) {
	var tunDone <-chan struct{}
	if s.tun != nil {
		tunDone = s.tun.Done()
	}
	var reason string
	select {
	case <-s.ctx.Done():
		return
	case <-s.process.done:
		reason = "Mihomo 意外退出"
	case <-s.bridgeDone:
		reason = "中继意外退出"
	case <-tunDone:
		reason = "TUN 服务已断开"
	}
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	e.mu.RLock()
	active := e.active
	e.mu.RUnlock()
	if active != s {
		return
	}
	err := e.stopLocked()
	if err != nil {
		reason += "，恢复网络设置失败"
	}
	e.mu.Lock()
	e.status.Phase = "failed"
	e.status.LastError = reason
	e.mu.Unlock()
}
