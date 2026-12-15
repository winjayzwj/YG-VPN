package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ygvpn/windows/account"
	"ygvpn/windows/engine"
	"ygvpn/windows/platform"
	"ygvpn/windows/profiles"
)

const switchWindow = 75 * time.Second

type desktop struct {
	assetsDir      string
	networkChanged chan struct{}
	suspended      atomic.Bool
	powerChanged   atomic.Bool
	closing        atomic.Bool
	mu             sync.Mutex
	lib            library
	lastPreview    *previewCache
	libPath        string
	persist        func(string, library) error
	wantConnection bool
	fallbackID     string
	switchDeadline time.Time
	account        *account.Client
	engine         *engine.Engine
	tray           *platform.Tray
	updater        updater
	quit           context.CancelFunc
	activeHash     [32]byte
	activeRaw      []byte
	billingID      atomic.Value
	usage          trafficQueue
}

type sourceView struct {
	Groups    []string `json:"groups,omitempty"`
	BatchID   string   `json:"batchID,omitempty"`
	BatchName string   `json:"batchName,omitempty"`
	account.SourceInfo
	ReadOnly bool              `json:"readOnly"`
	Remote   bool              `json:"remote"`
	ViaProxy bool              `json:"viaProxy"`
	Usage    map[string]uint64 `json:"usage,omitempty"`
}

func (d *desktop) list() []sourceView {
	sources := d.account.SourceList()
	items := make([]sourceView, 0, len(d.lib.Entries)+len(sources))
	for _, e := range d.lib.Entries {
		items = append(items, sourceView{SourceInfo: account.SourceInfo{ID: e.ID, Name: e.Name, Kind: e.Kind, Format: e.Kind, UpdatedAt: e.Updated.Format(time.RFC3339)}, Groups: e.Groups, BatchID: e.BatchID, BatchName: e.BatchName, Remote: e.URL != "", ViaProxy: e.ViaProxy, Usage: e.Usage})
	}
	for _, s := range sources {
		items = append(items, sourceView{SourceInfo: s, ReadOnly: true})
	}
	return items
}

func (d *desktop) source(l library, id string) (string, string) {
	if i := l.index(id); i >= 0 {
		return l.Entries[i].Name, l.Entries[i].Data
	}
	return d.account.Source(id)
}

func (d *desktop) raw(l library, id string) ([]byte, error) {
	_, data := d.source(l, id)
	if data == "" {
		return nil, errors.New("请先选择可用的节点或订阅")
	}
	return []byte(data), nil
}

func (d *desktop) start(l library) error { return d.startWithProxyConsent(l, false) }
func (d *desktop) startWithProxyConsent(l library, explicit bool) error {
	if d.closing.Load() {
		return errors.New("客户端正在退出")
	}
	b, err := d.raw(l, l.Selected)
	if err != nil {
		return err
	}
	opts := l.Settings
	opts.ProfileID = l.Selected
	opts.ControlPlaneURL = d.account.ServerURL()
	if err := d.engine.StartWithProxyConsent(b, opts, explicit); err != nil {
		return err
	}
	d.billingID.Store(d.account.BillingIdentity())
	d.wantConnection = true
	d.activeHash = sha256.Sum256(b)
	d.activeRaw = slices.Clone(b)
	return nil
}

func connectionLabel(st engine.Status, requested bool) string {
	switch {
	case !st.Running:
		return "未连接"
	case st.Evidence.Reason == "network_unavailable":
		return "等待网络"
	case st.Evidence.Reason == "direct_selection":
		return "策略直连"
	case st.Evidence.Reason == "route_unknown" || st.Evidence.Reason == "route_changed":
		return "路径待确认"
	case st.Health == engine.HealthUnreachable:
		return "网络异常"
	case st.Health == engine.HealthDegraded:
		return "网络波动"
	case !st.ExitVerified || st.Health != engine.HealthHealthy:
		return "验证中"
	case st.Mode == "direct":
		return "直连模式"
	case st.TUN || st.SystemProxy:
		return "已连接"
	case requested:
		return "代理已让出"
	default:
		return "仅本地代理"
	}
}

// Caller holds d.mu so preference and result describe the same session.
func (d *desktop) connectionStatus() engine.Status {
	st := d.engine.Status()
	st.Label = connectionLabel(st, d.lib.Settings.SystemProxyEnabled)
	return st
}

func (d *desktop) refreshTray() {
	if d.tray == nil {
		return
	}
	st := d.connectionStatus()
	s, active := st.Label, st.Running
	if !active && d.wantConnection && d.lib.AutoReconnect {
		s = "等待重连"
	}
	if active {
		if name, _ := d.source(d.lib, d.lib.Selected); name != "" {
			s += " · " + name
		}
	}
	if ms := st.LatencyMS; active && d.lib.TrayLatency && ms > 0 {
		s += fmt.Sprintf(" · %d ms", ms)
	}
	d.tray.SetStatus(s, active || d.wantConnection && d.lib.AutoReconnect)
}

func (d *desktop) localProxyURL() string {
	st := d.engine.Status()
	if !st.Running {
		return ""
	}
	port := st.MixedPort
	if port == 0 {
		port = st.HTTPPort
	}
	if port <= 0 || port > 65535 {
		return ""
	}
	return fmt.Sprintf("http://127.0.0.1:%d", port)
}

func (d *desktop) reconcile() {
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.refreshTray()
	if d.closing.Load() {
		return
	}
	d.lastPreview = nil
	b, err := d.raw(d.lib, d.lib.Selected)
	isAccountSource := strings.HasPrefix(d.lib.Selected, "node:") || strings.HasPrefix(d.lib.Selected, "cloud:")
	if owner, ok := d.billingID.Load().(string); ok && owner != "" && isAccountSource && owner != d.account.BillingIdentity() {
		d.wantConnection = false
		d.fallbackID = ""
		d.billingID.Store("")
		_ = d.engine.Stop()
	}
	if err != nil {
		d.wantConnection = false
		if d.engine.Status().Running {
			_ = d.engine.Stop()
		}
		d.lib.Selected = ""
		for _, v := range d.list() {
			if d.lib.Selected == "" || v.IsDefault {
				d.lib.Selected = v.ID
			}
		}
		if _, err = d.raw(d.lib, d.lib.Selected); err != nil {
			d.lib.Selected = ""
		}
		return
	}
	if d.engine.Status().Running && sha256.Sum256(b) != d.activeHash {
		if !d.subscriptionUpdateNeedsReconnect(b) {
			d.activeHash = sha256.Sum256(b)
			d.activeRaw = slices.Clone(b)
			return
		}
		if err = d.start(d.lib); err != nil {
			_ = d.engine.Stop()
			d.notify("线路更新", err)
		}
	}
}

func (d *desktop) subscriptionUpdateNeedsReconnect(nextRaw []byte) bool {
	if len(d.activeRaw) == 0 {
		return true
	}
	saved, _ := d.engine.OfflineSelections(d.lib.Selected)
	opts := d.lib.Settings
	opts.ProfileID = d.lib.Selected
	opts.ControlPlaneURL = d.account.ServerURL()
	opts.SavedGroupSelections = saved
	prevRes, err1 := profiles.Compile(d.activeRaw, opts)
	nextRes, err2 := profiles.Compile(nextRaw, opts)
	if err1 != nil || err2 != nil || prevRes.Format != "clash" || nextRes.Format != "clash" {
		return true
	}
	return profiles.SubscriptionUpdateRequiresReconnect(prevRes, nextRes, saved, nil)
}

func (d *desktop) notify(title string, err error) {
	if err != nil && d.tray != nil {
		_ = d.tray.Notify(title, err.Error())
	}
}

// apply updates both the running connection and the saved selection, rolling back on failure.
func (d *desktop) apply(next library, reconnect bool) error {
	return d.applyChange(next, reconnect, false)
}
func (d *desktop) applyChange(next library, reconnect, explicit bool) error {
	previous := d.lib
	old := d.engine.Status()
	wasActive := old.Running && reconnect
	verifiedPrevious := wasActive && old.ExitVerified
	if wasActive {
		if _, err := d.raw(next, next.Selected); err == nil {
			if err := d.startWithProxyConsent(next, explicit); err != nil {
				if current := d.engine.Status(); current.Running && current.StartedAt.Equal(old.StartedAt) {
					return err
				}
				if recoverErr := d.start(previous); recoverErr != nil {
					return errors.Join(err, fmt.Errorf("恢复原连接失败: %w", recoverErr))
				}
				return err
			}
		} else if err := d.engine.Stop(); err != nil {
			return err
		}
	}
	if next.Selected == "" {
		next.Resume = false
	}
	if err := d.persist(d.libPath, next); err != nil {
		if wasActive {
			if explicit && !old.SystemProxy && previous.Settings.SystemProxyEnabled {
				// A saved preference may already have yielded to another manager.
				err = errors.Join(err, d.engine.CancelProxyConsent())
				previous.Settings.SystemProxyEnabled = false
			}
			if restoreErr := d.start(previous); restoreErr != nil {
				return errors.Join(err, restoreErr)
			}
		}
		return err
	}
	if next.Selected == "" {
		d.wantConnection = false
	}
	if next.Selected != previous.Selected {
		d.fallbackID = ""
		if verifiedPrevious && next.Selected != "" {
			d.fallbackID = previous.Selected
			d.switchDeadline = time.Now().Add(switchWindow)
		}
	}
	d.lastPreview = nil
	d.lib = next
	return nil
}

type sourceInput struct {
	ImportRules bool   `json:"importRules,omitempty"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	Content     string `json:"content"`
	URL         string `json:"url"`
	ViaProxy    *bool  `json:"viaProxy"`
}

func (d *desktop) editSource(ctx context.Context, action string, p sourceInput) (any, error) {
	switch action {
	case "import", "refresh", "replace":
		return d.editSourceWithIO(ctx, action, p)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	l := d.lib
	i := l.index(p.ID)
	if i < 0 && (action == "delete" || action == "rename" || action == "export") {
		return nil, errors.New("此线路由账号管理，请在订阅或账号页面操作")
	}
	switch action {
	case "bulk":
		return d.bulk(p)
	case "drop-group":
		if p.ID == "" {
			return nil, errors.New("没有选中导入记录")
		}
		before := len(l.Entries)
		l.Entries = slices.DeleteFunc(slices.Clone(l.Entries), func(v entry) bool { return v.BatchID == p.ID })
		if before == len(l.Entries) {
			return nil, errors.New("没有此导入记录")
		}
		active := d.lib.index(l.Selected) >= 0 && l.index(l.Selected) < 0
		if active {
			l.Selected = ""
		}
		return nil, d.apply(l, active)
	case "package":
		if i < 0 && !strings.HasPrefix(p.ID, "node:") {
			return nil, errors.New("请选择可导出的节点")
		}
		name, data := d.source(l, p.ID)
		if data == "" {
			return nil, errors.New("请先选择可用的节点或订阅")
		}
		out, err := profiles.ExportNode([]byte(data), name)
		if err != nil {
			return nil, err
		}
		return map[string]string{"name": name, "format": "ygnode", "content": string(out)}, nil
	case "select":
		if _, err := d.raw(l, p.ID); err != nil {
			return nil, err
		}
		if l.Selected == p.ID {
			return nil, nil
		}
		l.Selected = p.ID
		return nil, d.apply(l, true)
	case "delete":
		l.Entries = slices.Delete(slices.Clone(l.Entries), i, i+1)
		active := l.Selected == p.ID
		if active {
			l.Selected = ""
			// Deleting the active source disconnects instead of routing to a different provider.
		}
		return nil, d.apply(l, active)
	case "rename":
		n := displayName(p.Name)
		if n == "" {
			return nil, errors.New("请输入名称")
		}
		l.Entries = slices.Clone(l.Entries)
		l.Entries[i].Name = n
		return nil, d.apply(l, false)
	case "export":
		v := l.Entries[i]
		return map[string]any{"name": v.Name, "format": v.Kind, "content": v.Data}, nil
	}
	return nil, errors.New("未知线路操作")
}

// editSourceWithIO runs remote subscription fetch and YAML compilation outside d.mu
// so slow network I/O or large profile parses never stall /api/state or tray updates.
func (d *desktop) editSourceWithIO(ctx context.Context, action string, p sourceInput) (any, error) {
	e := entry{Name: displayName(p.Name), URL: strings.TrimSpace(p.URL), Data: p.Content}
	var port int
	d.mu.Lock()
	if action == "refresh" || action == "replace" {
		i := d.lib.index(p.ID)
		if i < 0 {
			d.mu.Unlock()
			return nil, errors.New("此线路由账号管理，请在订阅或账号页面操作")
		}
		e = d.lib.Entries[i]
		if action == "refresh" && e.URL == "" {
			d.mu.Unlock()
			return nil, errors.New("该来源没有订阅地址")
		}
		if action == "replace" {
			e.Data = p.Content
			if n := displayName(p.Name); n != "" {
				e.Name = n
			}
		}
	}
	if p.ViaProxy != nil {
		e.ViaProxy = *p.ViaProxy
	}
	d.mu.Unlock()
	if e.URL != "" && action != "replace" && e.ViaProxy {
		if st := d.engine.Status(); st.Running {
			port = st.MixedPort
			if port == 0 {
				port = st.HTTPPort
			}
		}
	}

	if e.URL != "" && action != "replace" {
		if action == "import" && e.Data != "" {
			return nil, errors.New("请选择订阅地址或配置内容中的一项")
		}
		b, name, usage, err := fetchSubscription(ctx, e.URL, port)
		if err != nil {
			return nil, err
		}
		e.Data = string(b)
		e.Usage = usage
		if e.Name == "" {
			e.Name = name
		}
	}
	if len(e.Data) == 0 || len(e.Data) > profileLimit {
		return nil, errors.New("每份配置须在 16 MiB 以内且包含有效节点")
	}
	opts := profiles.DefaultOptions()
	result, err := profiles.Inspect([]byte(e.Data), opts)
	if err != nil {
		return nil, err
	}
	if e.Name == "" {
		e.Name = displayName(result.Name)
	}
	switch result.Format {
	case "wg-quick":
		e.Kind = "conf"
	case "ygnode":
		e.Kind = "ygnode"
	default:
		e.Kind = "yaml"
	}
	if e.Name == "" {
		e.Name = strings.ToUpper(e.Kind) + " 配置"
	}
	e.Updated = time.Now()

	d.mu.Lock()
	defer d.mu.Unlock()
	l := d.lib
	l.Entries = slices.Clone(l.Entries)
	if action == "import" {
		if len(l.Entries) >= 512 {
			return nil, errors.New("本地节点库已满")
		}
		e.ID, err = newID()
		if err != nil {
			return nil, err
		}
		l.Entries = append(l.Entries, e)
		if l.Selected == "" {
			l.Selected = e.ID
		}
	} else {
		i := l.index(p.ID)
		if i < 0 {
			return nil, errors.New("此线路由账号管理，请在订阅或账号页面操作")
		}
		cur := l.Entries[i]
		cur.Data = e.Data
		cur.Kind = e.Kind
		cur.Updated = e.Updated
		if action == "refresh" {
			cur.Usage = e.Usage
			if p.ViaProxy != nil {
				cur.ViaProxy = *p.ViaProxy
			}
			if cur.Name == "" {
				cur.Name = e.Name
			}
		} else {
			if n := displayName(p.Name); n != "" {
				cur.Name = n
			}
			if p.ViaProxy != nil {
				cur.ViaProxy = *p.ViaProxy
			}
		}
		l.Entries[i] = cur
		e.ID = cur.ID
	}
	return map[string]string{"id": e.ID}, d.apply(l, action != "import" && l.Selected == e.ID)
}

func (d *desktop) probe(ctx context.Context, id string) (any, error) {
	d.mu.Lock()
	b, err := d.raw(d.lib, id)
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	p, err := profiles.Inspect(b, profiles.DefaultOptions())
	if err != nil {
		return nil, err
	}
	host := p.EndpointHost
	if host == "" {
		return nil, errors.New("此订阅包含代理组，请在代理页面对具体节点测速")
	}
	if p.EndpointPort > 0 && (p.ProtocolType == "vless" || p.ProtocolType == "trojan" || p.ProtocolType == "http" || p.ProtocolType == "socks5") {
		start := time.Now()
		dial := net.Dialer{Timeout: 4 * time.Second}
		c, err := dial.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(p.EndpointPort)))
		if err != nil {
			return nil, errors.New("目标 TCP 端口未响应")
		}
		c.Close()
		return map[string]any{"latencyMs": max(1, time.Since(start).Milliseconds()), "method": "TCP"}, nil
	}
	ms, err := pingHost(ctx, host)
	if err != nil {
		return nil, err
	}
	return map[string]any{"latencyMs": ms, "method": "ICMP"}, nil
}

func (d *desktop) register(mux *http.ServeMux) {
	d.account.Register(mux)
	d.engine.Register(mux)
	d.previewRoutes(mux)
	mux.HandleFunc("GET /fonts/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		switch name {
		case "Ubuntu-Regular.ttf", "Ubuntu-Medium.ttf", "Ubuntu-Bold.ttf", "UbuntuMono-Regular.ttf", "UbuntuMono-Bold.ttf":
			w.Header().Set("Content-Type", "font/ttf")
			http.ServeFile(w, r, filepath.Join(d.assetsDir, "Fonts", name))
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		st := d.connectionStatus()
		reply(w, map[string]any{"wanted": d.wantConnection, "sources": d.list(), "selected": d.lib.Selected, "settings": d.lib.Settings, "connected": st.Running, "autoSyncOnLaunch": d.lib.AutoSyncOnLaunch, "connectOnLaunch": d.lib.ConnectOnLaunch, "autoReconnect": d.lib.AutoReconnect, "trayLatency": d.lib.TrayLatency, "autostart": platform.GetAutostart(), "update": d.updater.info(), "version": version, "traffic": st}, nil)
	})
	mux.HandleFunc("POST /api/source/{action}", func(w http.ResponseWriter, r *http.Request) {
		var p sourceInput
		if err := decode(r, &p); err != nil {
			reply(w, nil, err)
			return
		}
		action := r.PathValue("action")
		if action == "probe" {
			result, err := d.probe(r.Context(), p.ID)
			reply(w, result, err)
			return
		}
		result, err := d.editSource(r.Context(), action, p)
		d.mu.Lock()
		d.refreshTray()
		d.mu.Unlock()
		reply(w, result, err)
	})
	mux.HandleFunc("POST /api/settings", func(w http.ResponseWriter, r *http.Request) {
		reply(w, nil, d.settings(r))
	})
	mux.HandleFunc("POST /api/preferences", func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			AutoSyncOnLaunch, ConnectOnLaunch, AutoReconnect, TrayLatency *bool
			Appearance                                                    *string
		}
		err := decode(r, &p)
		if err == nil {
			d.mu.Lock()
			next := d.lib
			if p.Appearance != nil {
				switch *p.Appearance {
				case "system", "light", "dark":
					next.Appearance = *p.Appearance
				default:
					d.mu.Unlock()
					reply(w, nil, errors.New("无效的外观设置"))
					return
				}
			}
			if p.AutoSyncOnLaunch != nil {
				next.AutoSyncOnLaunch = *p.AutoSyncOnLaunch
			}
			if p.ConnectOnLaunch != nil {
				next.ConnectOnLaunch = *p.ConnectOnLaunch
			}
			if p.AutoReconnect != nil {
				next.AutoReconnect = *p.AutoReconnect
			}
			if p.TrayLatency != nil {
				next.TrayLatency = *p.TrayLatency
			}
			err = d.apply(next, false)
			d.mu.Unlock()
		}
		reply(w, nil, err)
	})
	mux.HandleFunc("POST /api/reconnect", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		err := d.start(d.lib)
		d.refreshTray()
		d.mu.Unlock()
		reply(w, nil, err)
	})
	mux.HandleFunc("POST /api/connect", func(w http.ResponseWriter, r *http.Request) { reply(w, nil, d.connect(true)) })
	mux.HandleFunc("POST /api/disconnect", func(w http.ResponseWriter, r *http.Request) { reply(w, nil, d.connect(false)) })
	mux.HandleFunc("POST /api/autostart", func(w http.ResponseWriter, r *http.Request) {
		var v struct{ Enabled bool }
		err := decode(r, &v)
		if err == nil {
			err = platform.SetAutostart(v.Enabled)
		}
		reply(w, nil, err)
	})
	mux.HandleFunc("POST /api/elevate", func(w http.ResponseWriter, r *http.Request) { reply(w, nil, platform.RequestTUNElevation()) })
	mux.HandleFunc("POST /api/update/check", func(w http.ResponseWriter, r *http.Request) {
		res, err := d.updater.check(r.Context())
		reply(w, res, err)
	})
	mux.HandleFunc("POST /api/update/install", func(w http.ResponseWriter, r *http.Request) {
		err := d.updater.install(r.Context())
		reply(w, nil, err)
		if err == nil {
			d.quit()
		}
	})
	mux.HandleFunc("POST /api/quit", func(w http.ResponseWriter, r *http.Request) { reply(w, nil, nil); d.quit() })
}

func (d *desktop) connect(enable bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.refreshTray()
	if d.closing.Load() {
		return errors.New("客户端正在退出")
	}
	if enable {
		if !d.engine.Status().Running {
			if err := d.start(d.lib); err != nil {
				return err
			}
		}
	} else {
		d.wantConnection = false
		d.fallbackID = ""
		if err := d.engine.Stop(); err != nil {
			return err
		}
	}
	return nil
}

func validateOptions(o profiles.Options) error {
	if err := profiles.ValidateOptions(o); err != nil {
		return err
	}
	if o.SystemProxyEnabled && o.MixedPort == 0 && o.HTTPPort == 0 {
		return errors.New("Windows 系统代理需要 HTTP 或混合端口")
	}
	return nil
}

func newDesktop(dir, assets string, quit context.CancelFunc) (*desktop, error) {
	// Only the primary instance enters here. A corrupt library or account
	// after power loss must not prevent recovery of a dead system proxy.
	lease, err := platform.RecoverStartupProxy()
	if err != nil {
		return nil, fmt.Errorf("恢复上次运行的系统代理: %w", err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "library.dpapi")
	lib, err := readLibrary(path)
	if err != nil {
		return nil, err
	}
	a, err := account.New(dir)
	if err != nil {
		return nil, err
	}
	e, err := engine.New(dir, assets, lease)
	if err != nil {
		return nil, err
	}
	d := &desktop{assetsDir: assets, networkChanged: make(chan struct{}, 1), lib: lib, libPath: path, persist: saveLibrary, account: a, engine: e, quit: quit}
	a.SetLocalProxyProvider(d.localProxyURL)
	d.updater.setLocalProxyProvider(d.localProxyURL)
	return d, nil
}
