package profiles

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	stdmaps "maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const maxProviderBytes = 32 << 20

type providerSource struct {
	Tun                                    bool
	Name, Key, URL, Kind, Format, Behavior string
	Headers                                http.Header
}

func pendingURL(key string) string { return "http://127.0.0.1:0/pending/" + key }

// ActivateProviders attaches a session-scoped, capability-protected feed for Mihomo's
// native provider refreshes. Both redirects and downloaded configurations are untrusted.
// TUN classical rule providers require the private session directory. Activation
// fetches and seeds those sources before publishing a config. Cancel ctx on stop.
func (r *Result) ActivateProviders(ctx context.Context, runtimeDir ...string) error {
	if len(runtimeDir) > 1 {
		return errors.New("expected at most one session directory")
	}
	dir := ""
	if len(runtimeDir) > 0 {
		dir = runtimeDir[0]
	}
	return r.activateProviders(ctx, dir, providerClient())
}

func (r *Result) activateProviders(ctx context.Context, dir string, client *http.Client) error {
	if len(r.sources) == 0 {
		return nil
	}
	if ctx == nil || ctx.Done() == nil {
		return errors.New("provider activation requires a cancellable session context")
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	var cfg obj
	if yaml.Unmarshal(r.Config, &cfg) != nil {
		return errors.New("invalid compiled provider config")
	}
	token := make([]byte, 32)
	if _, e := rand.Read(token); e != nil {
		return e
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return e
	}
	g := &providerGateway{host: ln.Addr().String(), prefix: "/" + hex.EncodeToString(token) + "/", entries: map[string]providerSource{}, client: client, slots: make(chan struct{}, 4)}
	for _, src := range r.sources {
		entries, _ := cfg[src.Kind+"-providers"].(obj)
		found := false
		for _, v := range entries {
			m, _ := v.(obj)
			if m != nil && str(m, "url") == pendingURL(src.Key) {
				m["url"] = "http://" + g.host + g.prefix + src.Key
				found = true
				break
			}
		}
		if !found {
			ln.Close()
			return errors.New("could not bind compiled provider")
		}
		g.entries[src.Key] = src
	}
	data, e := yaml.Marshal(cfg)
	if e != nil {
		ln.Close()
		return errors.New("could not serialize prepared provider config")
	}
	counts, err := g.seedRules(ctx, dir)
	if err != nil {
		ln.Close()
		return err
	}
	r.gateway = g
	r.RequiredRuleProviders = counts
	mux := http.NewServeMux()
	g.Register(mux)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() { <-ctx.Done(); _ = srv.Close(); g.client.CloseIdleConnections() }()
	go func() { _ = srv.Serve(ln) }()
	r.Config = data
	r.sources = nil
	return nil
}

// ConfirmProviderStartup releases the first snapshots only after the engine
// verifies the controller's loaded rule counts. Subsequent GETs refresh upstream.
func (r *Result) ConfirmProviderStartup() {
	if g := r.gateway; g != nil {
		g.mu.Lock()
		g.confirmed = true
		g.mu.Unlock()
	}
}

// ProviderErrors returns safe, current refresh errors keyed by rules/<provider>.
func (r *Result) ProviderErrors() map[string]string {
	if r.gateway == nil {
		return nil
	}
	g := r.gateway
	g.mu.Lock()
	defer g.mu.Unlock()
	return stdmaps.Clone(g.errors)
}

type providerGateway struct {
	mu           sync.Mutex
	latest       map[string][]byte
	confirmed    bool
	cachedBytes  int
	refreshing   map[string]bool
	errors       map[string]string
	host, prefix string
	entries      map[string]providerSource
	client       *http.Client
	slots        chan struct{}
}

func (g *providerGateway) Register(mux *http.ServeMux) { mux.HandleFunc("/", g.serve) }
func (g *providerGateway) serve(w http.ResponseWriter, r *http.Request) {
	fail := func(code int, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		fmt.Fprintf(w, `{"error":%q}`, msg)
	}
	if r.Host != g.host || !strings.HasPrefix(r.URL.Path, g.prefix) {
		fail(404, "unknown feed")
		return
	}
	src, ok := g.entries[strings.TrimPrefix(r.URL.Path, g.prefix)]
	if !ok {
		fail(404, "unknown feed")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		fail(405, "method not allowed")
		return
	}
	raw, status, err := g.payload(r.Context(), src)
	if err != nil {
		fail(status, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	_, _ = w.Write(raw)
}

// A failed refresh can never replace a live TUN policy with an empty source.
// The controller still receives the last verified rules; the UI reads the error.
func (g *providerGateway) payload(ctx context.Context, src providerSource) ([]byte, int, error) {
	g.mu.Lock()
	last, seeded := g.latest[src.Key]
	if seeded && (!g.confirmed || g.refreshing[src.Key]) {
		g.mu.Unlock()
		return last, 200, nil
	}
	if seeded {
		g.refreshing[src.Key] = true
	}
	g.mu.Unlock()
	var data []byte
	var err error
	status := http.StatusServiceUnavailable
	select {
	case g.slots <- struct{}{}:
		data, _, status, err = g.fetch(ctx, src)
		<-g.slots
	default:
		err = errors.New("provider fetch limit reached")
	}
	if !seeded {
		return data, status, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.refreshing, src.Key)
	key := "rules/" + src.Name
	total := g.cachedBytes - len(last) + len(data)
	if total > 64<<20 {
		err = errors.New("规则快照合计超过 64 MiB")
	}
	if err != nil {
		g.errors[key] = err.Error()
		return last, 200, nil
	}
	g.cachedBytes = total
	g.latest[src.Key] = data
	delete(g.errors, key)
	return data, 200, nil
}

func (s providerSource) requiresSeed() bool {
	return s.Tun && s.Kind == "rule" && s.Behavior == "classical"
}

func (g *providerGateway) fetch(ctx context.Context, src providerSource) ([]byte, int, int, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", src.URL, nil)
	if e != nil {
		return nil, 0, 502, errors.New("invalid provider URL")
	}
	if src.Headers != nil {
		req.Header = src.Headers.Clone()
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "clash-meta/YG-VPN")
	}
	res, e := g.client.Do(req)
	if e != nil {
		return nil, 0, 502, errors.New("provider fetch failed")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, 0, 502, errors.New("provider returned an unsuccessful response")
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, maxProviderBytes+1))
	if e != nil || len(raw) > maxProviderBytes {
		return nil, 0, 502, errors.New("provider download failed or exceeded limit")
	}
	data, count, e := validateProvider(src, raw)
	if e != nil {
		return nil, 0, 422, e
	}
	return data, count, 200, nil
}

func (g *providerGateway) seedRules(ctx context.Context, dir string) (map[string]int, error) {
	var required []providerSource
	for _, src := range g.entries {
		if src.requiresSeed() {
			required = append(required, src)
		}
	}
	if len(required) == 0 {
		return nil, nil
	}
	if !filepath.IsAbs(dir) {
		return nil, errors.New("TUN classical 规则预检需要私有会话目录")
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return nil, errors.New("无法打开会话目录")
	}
	defer root.Close()
	if e := root.Mkdir("providers", 0700); e != nil && !errors.Is(e, os.ErrExist) {
		return nil, errors.New("无法创建规则缓存目录")
	}
	var created []string
	committed := false
	defer func() {
		if !committed {
			for _, path := range created {
				_ = root.Remove(path)
			}
		}
	}()
	counts := make(map[string]int, len(required))
	initial := make(map[string][]byte, len(required))
	startup, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	total := 0
	for _, src := range required {
		body, count, _, e := g.fetch(startup, src)
		if e != nil {
			return nil, fmt.Errorf("TUN 规则源 %q 首次加载失败: %w", src.Name, e)
		}
		if count == 0 {
			return nil, errors.New("TUN classical 规则源为空")
		}
		total += len(body)
		if total > 64<<20 {
			return nil, errors.New("首次规则快照合计超过 64 MiB")
		}
		cache := filepath.Join("providers", "rule-"+src.Key+"."+src.Format)
		f, e := root.OpenFile(cache, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return nil, errors.New("无法创建独占规则缓存")
		}
		created = append(created, cache)
		_, we := f.Write(body)
		ce := f.Close()
		if we != nil || ce != nil {
			return nil, errors.New("无法完整写入规则缓存")
		}
		counts[src.Name] = count
		initial[src.Key] = body
	}
	if e := startup.Err(); e != nil {
		return nil, e
	}
	g.latest = initial
	g.cachedBytes = total
	g.refreshing = map[string]bool{}
	g.errors = map[string]string{}
	committed = true
	return counts, nil
}

func sanitizeProvider(s providerSource, raw []byte) ([]byte, error) {
	data, _, e := validateProvider(s, raw)
	return data, e
}
func validateProvider(s providerSource, raw []byte) ([]byte, int, error) {
	if s.Kind == "rule" && s.Format == "mrs" {
		// MRS is a binary domain or CIDR set; classical rules require inspection below.
		if s.Behavior == "classical" || len(raw) < 4 || !bytes.HasPrefix(raw, []byte{0x28, 0xb5, 0x2f, 0xfd}) {
			return nil, 0, errors.New("invalid binary rule set")
		}
		return raw, 0, nil
	}
	if s.Kind == "rule" && s.Format == "text" {
		var lines []string
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
		for sc.Scan() {
			v := strings.TrimSpace(sc.Text())
			if v != "" && !strings.HasPrefix(v, "#") {
				lines = append(lines, v)
			}
			if len(lines) > 250000 {
				return nil, 0, errors.New("rule provider too large")
			}
		}
		if e := sc.Err(); e != nil {
			return nil, 0, errors.New("invalid text provider")
		}
		if e := rulePayload(s.Behavior, lines, s.Tun); e != nil {
			return nil, 0, e
		}
		if len(lines) == 0 {
			return nil, 0, errors.New("empty rule provider")
		}
		return raw, len(lines), nil
	}
	v, e := yamlValue(raw)
	if e != nil {
		return nil, 0, errors.New("expected bounded Clash YAML provider")
	}
	m, ok := v.(obj)
	if !ok {
		return nil, 0, errors.New("invalid provider root")
	}
	if s.Kind == "proxy" {
		ps, e := maps(m["proxies"], 1000)
		if e != nil || len(ps) == 0 {
			return nil, 0, errors.New("expected nonempty provider proxies")
		}
		seen := map[string]bool{}
		for _, p := range ps {
			if e := validateProxy(p); e != nil {
				return nil, 0, e
			}
			name := str(p, "name")
			if seen[name] {
				return nil, 0, errors.New("duplicate provider proxy")
			}
			seen[name] = true
		}
		data, e := yaml.Marshal(obj{"proxies": ps})
		return data, len(ps), e
	}
	lines, e := texts(m["payload"], 200000)
	if e != nil || len(lines) == 0 {
		return nil, 0, errors.New("expected rule provider payload")
	}
	if e := rulePayload(s.Behavior, lines, s.Tun); e != nil {
		return nil, 0, e
	}
	data, e := yaml.Marshal(obj{"payload": lines})
	return data, len(lines), e
}

var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
}

func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" {
		return false
	}
	if a.Is6() && a.As16()[0]&0xe0 != 0x20 {
		return false
	}
	for _, p := range specialNetworks {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
func publicURL(s string) (*url.URL, error) {
	u, e := webURL(s, true)
	if e != nil {
		return nil, e
	}
	h := strings.ToLower(u.Hostname())
	if ip, e := netip.ParseAddr(h); e == nil {
		if publicAddr(ip) {
			return u, nil
		}
	} else if strings.Contains(h, ".") && !strings.HasSuffix(h, ".localhost") && !strings.HasSuffix(h, ".local") && !strings.HasSuffix(h, ".internal") {
		return u, nil
	}
	return nil, errors.New("provider needs a public HTTPS URL")
}
func providerClient() *http.Client {
	tr := &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: 8 * time.Second, ResponseHeaderTimeout: 15 * time.Second, MaxResponseHeaderBytes: 65536}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, p, e := net.SplitHostPort(addr)
		if e != nil {
			return nil, e
		}
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		if e != nil || len(ips) == 0 {
			return nil, errors.New("could not resolve provider")
		}
		for _, ip := range ips {
			if !publicAddr(ip) {
				return nil, errors.New("provider resolved to a restricted network")
			}
		}
		d := net.Dialer{Timeout: 7 * time.Second}
		for _, ip := range ips {
			conn, e := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), p))
			if e == nil {
				return conn, nil
			}
		}
		return nil, errors.New("unable to reach provider")
	}
	return &http.Client{Transport: tr, Timeout: 25 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 4 {
			return errors.New("too many redirects")
		}
		// Credentials belong only to the configured provider origin.
		for _, hop := range via {
			if !strings.EqualFold(hop.URL.Host, r.URL.Host) {
				r.Header = make(http.Header)
				r.Header.Set("User-Agent", "clash-meta/YG-VPN")
				break
			}
		}
		_, e := publicURL(r.URL.String())
		return e
	}}
}
