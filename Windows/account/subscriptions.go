package account

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

func subURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" || u.User != nil || u.Fragment != "" {
		return nil, bad("请输入有效的 HTTP 或 HTTPS 订阅网址")
	}
	return u, nil
}

var (
	carrierNAT  = netip.MustParsePrefix("100.64.0.0/10")
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")

	safeDirectTransport = &http.Transport{
		DialContext:            SafeDialContext(&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}),
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           16,
		IdleConnTimeout:        60 * time.Second,
		TLSHandshakeTimeout:    8 * time.Second,
		ResponseHeaderTimeout:  20 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	safeProxyMu         sync.Mutex
	safeProxyTransports = map[int]*http.Transport{}
)

func isPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsLoopback() && !carrierNAT.Contains(ip) && !thisNetwork.Contains(ip)
}

// ValidatePublicHost resolves host and rejects non-public, loopback, link-local,
// private, CGNAT, 0.0.0.0/8, and IPv4-mapped non-public IPv6 addresses.
func ValidatePublicHost(ctx context.Context, host string) error {
	_, err := publicAddresses(ctx, host)
	return err
}

// ValidateProxyTargetHost validates a host intended to be fetched via local proxy
// without invoking local direct DNS (which may return TUN Fake-IP or poisoned IPs).
// IP literals are checked strictly for public routability; hostnames reject local/reserved names.
func ValidateProxyTargetHost(host string) error {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]")), ".")
	if h == "" {
		return bad("订阅网址须指向公网服务器")
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if !isPublicIP(ip) {
			return bad("订阅网址须指向公网服务器")
		}
		return nil
	}
	if h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".internal") ||
		strings.HasSuffix(h, ".home.arpa") ||
		!strings.Contains(h, ".") {
		return bad("订阅网址须指向公网服务器")
	}
	return nil
}

func publicAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, bad("无法解析订阅服务器地址")
	}
	for _, ip := range ips {
		if !isPublicIP(ip) {
			return nil, bad("订阅网址须指向公网服务器")
		}
	}
	return ips, nil
}

// SafeDialContext dials only validated public IP addresses to prevent SSRF and DNS rebinding.
func SafeDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := publicAddresses(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			var conn net.Conn
			conn, err = dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
		}
		return nil, err
	}
}

func safeProxyTransport(proxyPort int) *http.Transport {
	safeProxyMu.Lock()
	defer safeProxyMu.Unlock()
	if tr, ok := safeProxyTransports[proxyPort]; ok {
		return tr
	}
	if len(safeProxyTransports) >= 8 {
		for k, v := range safeProxyTransports {
			v.CloseIdleConnections()
			delete(safeProxyTransports, k)
		}
	}
	tr := &http.Transport{
		Proxy:                  http.ProxyURL(&url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort))}),
		DialContext:            (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:           16,
		IdleConnTimeout:        60 * time.Second,
		TLSHandshakeTimeout:    8 * time.Second,
		ResponseHeaderTimeout:  20 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	safeProxyTransports[proxyPort] = tr
	return tr
}

// NewSafeHTTPClient returns an SSRF-hardened HTTP client with connection pooling.
// When proxyPort > 0, traffic routes through 127.0.0.1:proxyPort while still validating public targets.
func NewSafeHTTPClient(proxyPort int, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tr := safeDirectTransport
	if proxyPort != 0 {
		tr = safeProxyTransport(proxyPort)
	}
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return bad("订阅服务器重定向次数过多")
		}
		if _, err := subURL(req.URL.String()); err != nil {
			return err
		}
		if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return bad("订阅重定向要求降低连接安全性")
		}
		req.Header.Del("Referer")
		if proxyPort != 0 {
			return ValidateProxyTargetHost(req.URL.Hostname())
		}
		return nil
	}}
}

// DownloadSubscription shares the validated, unauthenticated transport.
// The desktop also accepts node files, so format checks stay with the caller.
func DownloadSubscription(ctx context.Context, raw string, proxyPort int) ([]byte, *url.URL, http.Header, error) {
	u, err := subURL(raw)
	if err != nil {
		return nil, nil, nil, err
	}
	if proxyPort < 0 || proxyPort > 65535 {
		return nil, nil, nil, bad("本机代理端口无效")
	}
	if proxyPort != 0 {
		if err := ValidateProxyTargetHost(u.Hostname()); err != nil {
			return nil, nil, nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return nil, nil, nil, bad("订阅网址无效")
	}
	req.Header.Set("User-Agent", "clash-verge/v2.0.0 mihomo/1.19")
	req.Header.Set("Accept", "application/yaml, text/yaml, text/plain, */*")
	resp, err := NewSafeHTTPClient(proxyPort, 30*time.Second).Do(req)
	if err != nil {
		return nil, nil, nil, &problem{502, "subscription_unreachable", "无法连接订阅服务器，请检查网址、网络或代理"}
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, nil, nil, &problem{502, "subscription_http", fmt.Sprintf("订阅服务器返回 HTTP %d", resp.StatusCode)}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxYAML+1))
	if err != nil || len(b) == 0 || len(b) > maxYAML {
		return nil, nil, nil, bad("订阅为空、超过 16 MiB 或读取失败")
	}
	return b, u, resp.Header, nil
}

func fetchSubscription(ctx context.Context, raw string, proxyPort int) (source, error) {
	b, u, h, err := DownloadSubscription(ctx, raw, proxyPort)
	if err != nil {
		return source{}, err
	}
	name := u.Hostname()
	if _, params, err := mime.ParseMediaType(h.Get("Content-Disposition")); err == nil {
		base := path.Base(strings.ReplaceAll(params["filename"], "\\", "/"))
		if validName(base) && base != "." {
			name = strings.TrimSuffix(base, path.Ext(base))
			if !validName(name) {
				name = base
			}
		}
	}
	item := source{SourceInfo: SourceInfo{Name: name, Host: u.Hostname(), Kind: "url", Format: "yaml", ProxyPort: proxyPort, UpdatedAt: time.Now().UTC().Format(time.RFC3339)}, URL: u.String(), Data: string(b)}
	if err = inspectYAML(item.Data, &item.SourceInfo); err != nil {
		return source{}, err
	}
	for _, part := range strings.Split(h.Get("Subscription-Userinfo"), ";") {
		key, val, ok := strings.Cut(part, "=")
		n, err := strconv.ParseUint(strings.TrimSpace(val), 10, 63)
		if !ok || err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "upload":
			item.UploadBytes = n
		case "download":
			item.DownloadBytes = n
		case "total":
			item.TotalBytes = n
		case "expire":
			if n > 0 && n <= 253402300799 {
				item.ExpireAt = time.Unix(int64(n), 0).UTC().Format(time.RFC3339)
			}
		}
	}
	return item, nil
}

func validName(name string) bool {
	return strings.TrimSpace(name) != "" && len([]rune(name)) <= 128 && strings.IndexFunc(name, unicode.IsControl) < 0
}

// Older callers supplied just the port. New callers can prefer the proxy
// while temporarily fetching directly when the desktop has no proxy listener.
func subscriptionProxy(old SourceInfo, p input) (port int, preferred bool) {
	port, preferred = old.ProxyPort, old.ViaProxy || old.ProxyPort != 0
	if p.ProxyPort != nil {
		port = *p.ProxyPort
		preferred = port != 0
	}
	if p.ViaProxy != nil {
		preferred = *p.ViaProxy
	}
	if !preferred {
		port = 0
	}
	return port, preferred
}

func (c *Client) subscription(ctx context.Context, s *state, action string, p input) error {
	i := slices.IndexFunc(s.Local, func(item source) bool { return item.ID == p.ID })
	name := strings.TrimSpace(p.Name)
	if name != "" && !validName(name) {
		return bad("订阅名称无效")
	}
	if action == "subscriptions/import" {
		if (p.URL == "") == (p.YAML == "") {
			return bad("请选择文件或输入订阅网址")
		}
		var item source
		if p.URL != "" {
			var err error
			port, preferred := subscriptionProxy(SourceInfo{}, p)
			item, err = fetchSubscription(ctx, p.URL, port)
			if err != nil {
				return err
			}
			item.ViaProxy = preferred
		} else {
			item = source{SourceInfo: SourceInfo{Name: "本地订阅", Kind: "file", Format: "yaml", UpdatedAt: time.Now().UTC().Format(time.RFC3339)}, Data: p.YAML}
			if err := inspectYAML(p.YAML, &item.SourceInfo); err != nil {
				return err
			}
		}
		id, err := uuid()
		if err != nil {
			return err
		}
		item.ID = "local:" + id
		if name != "" {
			item.Name = name
		}
		s.Local = append(s.Local, item)
		return c.save(*s, true)
	}
	if i < 0 {
		return &problem{404, "not_found", "找不到可编辑的本机订阅"}
	}
	switch action {
	case "subscriptions/rename":
		if !validName(name) {
			return bad("请输入订阅名称")
		}
		s.Local[i].Name = name
	case "subscriptions/delete":
		s.Local = slices.Delete(s.Local, i, i+1)
	case "subscriptions/refresh":
		old := s.Local[i]
		if old.Kind != "url" {
			return bad("该订阅没有远程网址")
		}
		port, preferred := subscriptionProxy(old.SourceInfo, p)
		item, err := fetchSubscription(ctx, old.URL, port)
		if err != nil {
			return err
		}
		item.ID = old.ID
		item.Name = old.Name
		item.ViaProxy = preferred
		s.Local[i] = item
	default:
		return bad("未知的订阅操作")
	}
	return c.save(*s, true)
}
