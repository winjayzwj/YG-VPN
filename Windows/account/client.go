// Package account owns the encrypted device identity, VPN user session and source catalog.
package account

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ygvpn/windows/platform"
)

const (
	DefaultServerURL       = "https://vpn.zelya.ai"
	LegacyDefaultServerURL = "https://yg-vpn.juvymark1.workers.dev"

	defaultServer = DefaultServerURL
)

// ID is also the Sources map key. Format is "ygnode" or "yaml".
type SourceInfo struct {
	ID                string          `json:"id"`
	Name              string          `json:"name"`
	Kind              string          `json:"kind"` // node, cloud, file or url
	Format            string          `json:"format"`
	Issue             string          `json:"issue,omitempty"`
	Status            string          `json:"status,omitempty"`
	RegionCode        string          `json:"regionCode,omitempty"`
	ServerLabel       string          `json:"serverLabel,omitempty"`
	ExitIP            string          `json:"exitIP,omitempty"`
	Protocols         []string        `json:"protocols,omitempty"`
	LatencyMs         *int            `json:"latencyMs,omitempty"`
	IsDefault         bool            `json:"isDefault,omitempty"`
	MonthlyQuotaBytes uint64          `json:"monthlyQuotaBytes,omitempty"`
	MonthlyTraffic    json.RawMessage `json:"monthlyTraffic,omitempty"`
	UpdatedAt         string          `json:"updatedAt,omitempty"`
	ContentHash       string          `json:"contentHash,omitempty"`
	ProxyCount        int             `json:"proxyCount,omitempty"`
	GroupCount        int             `json:"groupCount,omitempty"`
	RuleCount         int             `json:"ruleCount,omitempty"`
	UploadBytes       uint64          `json:"uploadBytes,omitempty"`
	DownloadBytes     uint64          `json:"downloadBytes,omitempty"`
	TotalBytes        uint64          `json:"totalBytes,omitempty"`
	ExpireAt          string          `json:"expireAt,omitempty"`
	Host              string          `json:"host,omitempty"`
	ProxyPort         int             `json:"proxyPort,omitempty"`
	ViaProxy          bool            `json:"viaProxy,omitempty"`
}

type source struct {
	SourceInfo
	Data string
	URL  string
}
type user struct {
	ID             string          `json:"id"`
	Username       string          `json:"username"`
	Email          string          `json:"email"`
	Status         string          `json:"status"`
	Role           string          `json:"role"`
	AccountType    string          `json:"accountType"`
	IsAdmin        bool            `json:"isAdmin"`
	AvatarID       string          `json:"avatarId"`
	MaxDevices     int             `json:"maxDevices"`
	ExpiresAt      *time.Time      `json:"expiresAt"`
	SyncVersion    int64           `json:"syncVersion"`
	MonthlyTraffic json.RawMessage `json:"monthlyTraffic,omitempty"`
}
type device struct {
	ID             string          `json:"id"`
	Name           string          `json:"deviceName"`
	OSVersion      string          `json:"osVersion"`
	TunnelIP       string          `json:"tunnelIP"`
	LastSeenAt     string          `json:"lastSeenAt"`
	IsCurrent      bool            `json:"isCurrent"`
	MonthlyTraffic json.RawMessage `json:"monthlyTraffic,omitempty"`
}
type session struct {
	AccessToken  string
	RefreshToken string
	User         user
	Device       device
	Devices      []device
	SyncedAt     string
	Cloud        []source
}

type state struct {
	Version     int
	Fingerprint string
	PrivateKey  []byte
	ServerURL   string
	Identifier  string
	Session     *session
	Local       []source
}

type refreshCall struct {
	done chan struct{}
	gen  uint64
	err  error
}

type Client struct {
	mu                 sync.RWMutex
	write              sync.Mutex
	loginLogout        sync.Mutex
	localProxyMu       sync.RWMutex
	localProxyProvider func() string
	refreshMu          sync.Mutex
	inflightRefresh    *refreshCall
	sessionGen         atomic.Uint64
	activeWriteGen     uint64 // guarded by c.write
	path               string
	seal               func([]byte) ([]byte, error)
	http               *http.Client // 测试兼容钩子：替换 c.http 或其 Transport 时接管请求
	defaultHTTP        *http.Client
	defaultHTTPTr      http.RoundTripper
	directHTTP         *http.Client
	systemProxyHTTP    *http.Client
	localProxyHTTP     *http.Client
	proxyCheck         func(*url.URL) bool
	s                  state // Published snapshots are immutable.
	changed            func()
	expiry             *time.Timer
	revision           uint64
	wasActive          bool
}

func New(dir string) (*Client, error) {
	return open(dir, platform.Seal, platform.Unseal)
}

func open(dir string, seal, unseal func([]byte) ([]byte, error)) (*Client, error) {
	if dir == "" {
		return nil, errors.New("缺少账户数据目录")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	direct := NewControlPlaneClient(TransportDirect, DirectRequestTimeout, DirectRequestTimeout)
	proxyClient := NewControlPlaneClient(TransportSystemProxy, ProxyRequestTimeout, ProxyRequestTimeout)
	localProxyClient := NewControlPlaneClient(TransportLocalProxy, ProxyRequestTimeout, ProxyRequestTimeout)
	compat := &http.Client{Timeout: DirectRequestTimeout, Transport: direct.Transport, CheckRedirect: noRedirect}
	c := &Client{
		path:            filepath.Join(dir, "account.dpapi"),
		seal:            seal,
		http:            compat,
		defaultHTTP:     compat,
		defaultHTTPTr:   direct.Transport,
		directHTTP:      direct,
		systemProxyHTTP: proxyClient,
		localProxyHTTP:  localProxyClient,
		s:               state{Version: 1, ServerURL: defaultServer},
	}
	c.sessionGen.Store(1)
	b, err := os.ReadFile(c.path)
	locked := errors.Is(err, os.ErrNotExist)
	if locked {
		b, err = os.ReadFile(c.path + ".signedout")
		if errors.Is(err, os.ErrNotExist) {
			return c, nil
		}
	}
	if err != nil {
		return nil, err
	}
	b, err = unseal(b)
	defer clear(b)
	if err != nil {
		return nil, fmt.Errorf("解密账户数据失败: %w", err)
	}
	if err = json.Unmarshal(b, &c.s); err != nil || c.s.Version != 1 {
		return nil, errors.New("账户数据格式无效")
	}
	if locked {
		c.s.Session = nil
	}
	if c.s.Session != nil {
		if _, err = ecdh.X25519().NewPrivateKey(c.s.PrivateKey); err != nil {
			return nil, errors.New("设备密钥无效")
		}
	}
	if migrated, changed := migratePersistedServerURL(c.s.ServerURL); changed {
		c.s.ServerURL = migrated
		if !locked && c.seal != nil {
			_ = c.save(c.s, false)
		}
	}
	c.wasActive = c.s.active()
	return c, nil
}

func uuid() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

func (s *state) identity() (string, error) {
	if len(s.PrivateKey) == 0 {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return "", err
		}
		s.PrivateKey = k.Bytes()
		s.PrivateKey[0] &= 248
		s.PrivateKey[31] &= 127
		s.PrivateKey[31] |= 64
	}
	if s.Fingerprint == "" {
		id, err := uuid()
		if err != nil {
			return "", err
		}
		s.Fingerprint = id
	}
	k, err := ecdh.X25519().NewPrivateKey(s.PrivateKey)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

func (c *Client) snapshot() state { c.mu.RLock(); defer c.mu.RUnlock(); return c.s }

// The Worker encodes the refresh deadline in ygr1.<unix-expiry>.<nonce>.<signature>.
// Use it only to shorten offline access; the Worker verifies the token on refresh.
func (x session) deadline() time.Time {
	var limit time.Time
	if x.User.ExpiresAt != nil {
		limit = *x.User.ExpiresAt
	}
	if strings.HasPrefix(x.RefreshToken, "ygr1.") {
		parts := strings.SplitN(x.RefreshToken, ".", 4)
		exp, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || len(parts) != 4 || exp <= 0 {
			return time.Unix(0, 0)
		}
		t := time.Unix(exp, 0)
		if limit.IsZero() || t.Before(limit) {
			limit = t
		}
	}
	return limit
}
func (s state) active() bool {
	if s.Session == nil || s.Session.User.Status != "active" {
		return false
	}
	t := s.Session.deadline()
	return t.IsZero() || time.Now().Before(t)
}
func (s state) catalog() []source {
	if !s.active() {
		return s.Local
	}
	return append(slices.Clone(s.Session.Cloud), s.Local...)
}
func (s state) editable() state {
	s.Local = slices.Clone(s.Local)
	if s.Session != nil {
		x := *s.Session
		x.Devices = slices.Clone(x.Devices)
		x.Cloud = slices.Clone(x.Cloud)
		s.Session = &x
	}
	return s
}

// SourceList returns connectable descriptions. Maintenance nodes remain visible in /state only.
func (c *Client) SourceList() []SourceInfo {
	items := c.snapshot().catalog()
	out := make([]SourceInfo, 0, len(items))
	for _, item := range items {
		if item.Data != "" {
			info := item.SourceInfo
			info.Protocols = slices.Clone(info.Protocols)
			info.MonthlyTraffic = slices.Clone(info.MonthlyTraffic)
			if info.LatencyMs != nil {
				v := *info.LatencyMs
				info.LatencyMs = &v
			}
			out = append(out, info)
		}
	}
	return out
}

// Source returns one immutable entry, with the same last-nonempty precedence as Sources.
func (c *Client) Source(id string) (name, content string) {
	s := c.snapshot()
	find := func(items []source) (string, string) {
		for i := len(items) - 1; i >= 0; i-- {
			if items[i].ID == id && items[i].Data != "" {
				return items[i].Name, items[i].Data
			}
		}
		return "", ""
	}
	if name, content = find(s.Local); content == "" && s.active() {
		return find(s.Session.Cloud)
	}
	return name, content
}

func (c *Client) Sources() (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, item := range c.snapshot().catalog() {
		if item.Data != "" {
			out[item.ID] = []byte(item.Data)
		}
	}
	return out, nil
}

// SetOnSourcesChanged installs the parent's active-source reconciliation callback.
// The callback can read the catalog without a lock held by a writer, including when the cached account expires offline.
func (c *Client) SetOnSourcesChanged(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.changed = f
	c.armExpiryLocked()
}
func (c *Client) armExpiryLocked() {
	if c.expiry != nil {
		c.expiry.Stop()
		c.expiry = nil
	}
	if !c.s.active() || c.changed == nil {
		return
	}
	deadline := c.s.Session.deadline()
	if deadline.IsZero() {
		return
	}
	c.expiry = time.AfterFunc(time.Until(deadline), func() {
		c.mu.Lock()
		f := c.changed
		expired := c.wasActive && !c.s.active()
		if expired {
			c.wasActive = false
		}
		c.mu.Unlock()
		if expired && f != nil {
			f()
		}
	})
}

// SetLocalProxyProvider configures an optional callback that returns the active
// local VPN HTTP/mixed proxy URL (e.g. "http://127.0.0.1:7897") when connected,
// or "" when disconnected.
func (c *Client) SetLocalProxyProvider(fn func() string) {
	c.localProxyMu.Lock()
	c.localProxyProvider = fn
	c.localProxyMu.Unlock()
}

func (c *Client) localProxyURL() string {
	c.localProxyMu.RLock()
	fn := c.localProxyProvider
	c.localProxyMu.RUnlock()
	if fn == nil {
		return ""
	}
	return strings.TrimSpace(fn())
}

func (c *Client) bumpSessionGen() uint64 {
	gen := c.sessionGen.Add(1)
	c.activeWriteGen = gen
	return gen
}

func (c *Client) change(fn func(*state) error) error {
	c.write.Lock()
	c.activeWriteGen = c.sessionGen.Load()
	c.mu.RLock()
	rev := c.revision
	c.mu.RUnlock()
	s := c.snapshot().editable()
	err := fn(&s)
	c.mu.RLock()
	changed := c.changed
	notify := rev != c.revision
	c.mu.RUnlock()
	c.activeWriteGen = 0
	c.write.Unlock()
	if notify && changed != nil {
		changed()
	}
	return err
}

// Refresh refreshes the current session token with singleflight coalescing and
// session-generation fencing against concurrent logout or account switches.
func (c *Client) Refresh(ctx context.Context) error {
	c.refreshMu.Lock()
	gen := c.sessionGen.Load()
	if call := c.inflightRefresh; call != nil && call.gen == gen {
		c.refreshMu.Unlock()
		select {
		case <-call.done:
			if c.sessionGen.Load() != gen {
				return unauthorized
			}
			return call.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	call := &refreshCall{done: make(chan struct{}), gen: gen}
	c.inflightRefresh = call
	c.refreshMu.Unlock()

	err := c.change(func(s *state) error {
		if c.sessionGen.Load() != gen {
			return unauthorized
		}
		return c.refresh(ctx, s)
	})
	call.err = err
	close(call.done)

	c.refreshMu.Lock()
	if c.inflightRefresh == call {
		c.inflightRefresh = nil
	}
	c.refreshMu.Unlock()
	if err == nil && c.sessionGen.Load() != gen {
		return unauthorized
	}
	return err
}

// WriteSealedAtomic marshals v as JSON, protects it with seal, and atomically replaces path.
func WriteSealedAtomic(path string, v any, seal func([]byte) ([]byte, error)) error {
	return platform.WriteSealedJSON(path, v, seal)
}

// save publishes only after atomic replacement succeeds.
func (c *Client) save(s state, sourcesChanged bool) error {
	if c.activeWriteGen != 0 && c.sessionGen.Load() != c.activeWriteGen {
		return unauthorized
	}
	if err := WriteSealedAtomic(c.path, s, func(raw []byte) ([]byte, error) {
		out, err := c.seal(raw)
		if err != nil {
			return nil, fmt.Errorf("保护账户数据失败: %w", err)
		}
		return out, nil
	}); err != nil {
		return err
	}
	if c.activeWriteGen != 0 && c.sessionGen.Load() != c.activeWriteGen {
		return unauthorized
	}
	_ = os.Remove(c.path + ".signedout")
	c.publish(s, sourcesChanged)
	return nil
}

func (c *Client) publish(s state, changed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	active := s.active()
	changed = changed || c.wasActive != active
	c.wasActive = active
	c.s = s.editable()
	if changed {
		c.revision++
	}
	c.armExpiryLocked()
}

func (c *Client) clear(s *state) error {
	c.bumpSessionGen()
	s.Session = nil
	if err := c.save(*s, true); err != nil {
		// Deny cached sources for this process even if Windows refuses the disk write.
		c.publish(*s, true)
		// A failed reseal must not resurrect cloud access after restarting. The
		// renamed snapshot can recover device identity and local subscriptions only.
		if renameErr := os.Rename(c.path, c.path+".signedout"); renameErr == nil || errors.Is(renameErr, os.ErrNotExist) {
			return nil
		}
		return &problem{500, "logout_storage_error", "已锁定本次会话，但未能清除磁盘会话，请检查磁盘权限后再次退出。"}
	}
	return nil
}

func (c *Client) Sync(ctx context.Context) error {
	return c.change(func(s *state) error { return c.sync(ctx, s) })
}

func (s state) billingIdentity() string {
	if !s.active() {
		return ""
	}
	return s.Session.User.ID + "/" + s.Session.Device.ID
}

// BillingIdentity is captured when the engine starts metering a connection.
func (c *Client) BillingIdentity() string { return c.snapshot().billingIdentity() }
func (c *Client) ServerURL() string       { return c.snapshot().ServerURL }

// ReportTrafficFor discards stale samples when the billed account or device changed.
// The Worker has no idempotency key; ambiguous delivery is reported to the caller.
func (c *Client) ReportTrafficFor(ctx context.Context, identity, sourceID string, rxDelta, txDelta uint64) error {
	if identity == "" || !strings.HasPrefix(sourceID, "node:") || rxDelta == 0 && txDelta == 0 {
		return nil
	}
	return c.change(func(s *state) error {
		if identity != s.billingIdentity() {
			return nil
		}
		return c.traffic(ctx, s, sourceID, rxDelta, txDelta)
	})
}

// DesktopIdentity omits session credentials and device keys.
func (c *Client) DesktopIdentity() (username, avatar, identifier string, active bool) {
	s := c.snapshot()
	if !s.active() {
		return "", "", s.Identifier, false
	}
	return s.Session.User.Username, s.Session.User.AvatarID, "", true
}
