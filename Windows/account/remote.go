package account

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	primaryControlPlaneHost = "vpn.zelya.ai"
	legacyControlPlaneHost  = "yg-vpn.juvymark1.workers.dev"

	DirectRequestTimeout = 8 * time.Second
	ProxyRequestTimeout  = 10 * time.Second
)

type ControlPlaneTransport int

const (
	TransportDirect ControlPlaneTransport = iota
	TransportSystemProxy
	TransportLocalProxy
)

type fallbackPolicy int

const (
	fallbackFull fallbackPolicy = iota
	fallbackPreConnectOnly
	fallbackPreConnectWithLocalProxy
)

type ControlPlaneAttempt struct {
	URL       string
	Transport ControlPlaneTransport
	ProxyURL  string
}

type localProxyCtxKey struct{}

// WithLocalProxy binds a per-request local proxy URL for TransportLocalProxy clients.
func WithLocalProxy(ctx context.Context, proxyURL string) context.Context {
	if strings.TrimSpace(proxyURL) == "" {
		return ctx
	}
	return context.WithValue(ctx, localProxyCtxKey{}, strings.TrimSpace(proxyURL))
}

func localProxyFromContext(req *http.Request) (*url.URL, error) {
	if req == nil {
		return nil, nil
	}
	raw, _ := req.Context().Value(localProxyCtxKey{}).(string)
	if raw == "" {
		return nil, nil
	}
	return url.Parse(raw)
}

type problem struct {
	status  int
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (p *problem) Error() string { return p.Message }
func bad(message string) error   { return &problem{400, "bad_request", message} }

var unauthorized = &problem{401, "login_required", "请重新登录账户"}
var invalidResponse = &problem{502, "invalid_response", "控制面响应不完整"}
var gatewayUnauthorized = &problem{502, "gateway_401", "认证网关返回异常（HTTP 401），请检查网络或代理设置后重试"}
var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var nameRE = regexp.MustCompile(`^[A-Za-z0-9._@-]{2,64}$`)
var avatarRE = regexp.MustCompile(`^(|A(0[1-9]|[12][0-9]|30))$`)

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	return net.ParseIP(h).IsLoopback() || h == "localhost"
}

func isLocalHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	return isLoopbackHost(h) || strings.HasSuffix(h, ".local")
}

func matchesControlPlaneOrigin(raw, expectedHost string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil || !strings.EqualFold(u.Scheme, "https") || !strings.EqualFold(u.Hostname(), expectedHost) {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	return strings.TrimRight(u.Path, "/") == "" && u.RawQuery == "" && u.Fragment == "" && !u.ForceQuery
}

func isPrimaryDefaultServerURL(raw string) bool {
	return matchesControlPlaneOrigin(raw, primaryControlPlaneHost)
}

func isLegacyDefaultServerURL(raw string) bool {
	return matchesControlPlaneOrigin(raw, legacyControlPlaneHost)
}

func serverURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", bad("请输入有效的控制面网址")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname())) {
		return "", bad("远程控制面须使用 HTTPS")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func canonicalServerURL(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return defaultServer, nil
	}
	normalized, err := serverURL(raw)
	if err != nil {
		return "", err
	}
	if isLegacyDefaultServerURL(normalized) || isPrimaryDefaultServerURL(normalized) {
		return defaultServer, nil
	}
	return normalized, nil
}

func migratePersistedServerURL(raw string) (string, bool) {
	if strings.TrimSpace(raw) == "" {
		return defaultServer, true
	}
	if isLegacyDefaultServerURL(raw) || isPrimaryDefaultServerURL(raw) {
		return defaultServer, raw != defaultServer
	}
	return raw, false
}

func alternateControlPlaneBaseURL(raw string) string {
	if isPrimaryDefaultServerURL(raw) {
		return LegacyDefaultServerURL
	}
	if isLegacyDefaultServerURL(raw) {
		return defaultServer
	}
	return ""
}

// AlternateControlPlaneURL swaps vpn.zelya.ai <-> yg-vpn.juvymark1.workers.dev while preserving path and query.
func AlternateControlPlaneURL(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.User != nil || !strings.EqualFold(u.Scheme, "https") {
		return ""
	}
	if port := u.Port(); port != "" && port != "443" {
		return ""
	}
	switch strings.ToLower(u.Hostname()) {
	case primaryControlPlaneHost:
		u.Host = legacyControlPlaneHost
		return u.String()
	case legacyControlPlaneHost:
		u.Host = primaryControlPlaneHost
		return u.String()
	default:
		return ""
	}
}

func firstEnv(keys ...string) string {
	for _, key := range keys {
		if v, ok := os.LookupEnv(key); ok {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func noProxyMatch(u *url.URL) bool {
	raw := firstEnv("NO_PROXY", "no_proxy")
	if raw == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else if strings.EqualFold(u.Scheme, "http") {
			port = "80"
		}
	}
	ip := net.ParseIP(host)
	for _, part := range strings.Split(raw, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p == "" {
			continue
		}
		if p == "*" {
			return true
		}
		if _, cidr, err := net.ParseCIDR(p); err == nil {
			if ip != nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		pHost, pPort := p, ""
		if h, pt, err := net.SplitHostPort(p); err == nil {
			pHost, pPort = strings.Trim(h, "[]"), pt
		} else {
			pHost = strings.Trim(p, "[]")
		}
		if pPort != "" && pPort != port {
			continue
		}
		trimmed := strings.TrimPrefix(pHost, ".")
		if trimmed == "" {
			continue
		}
		if host == trimmed || strings.HasSuffix(host, "."+trimmed) {
			return true
		}
	}
	return false
}

func proxyURLForTarget(u *url.URL) (*url.URL, error) {
	if u == nil || isLocalHost(u.Hostname()) || noProxyMatch(u) {
		return nil, nil
	}
	var raw string
	switch strings.ToLower(u.Scheme) {
	case "https":
		raw = firstEnv("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")
	case "http":
		raw = firstEnv("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
	default:
		raw = firstEnv("ALL_PROXY", "all_proxy")
	}
	if raw == "" {
		return nil, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	pu, err := url.Parse(raw)
	if err != nil || pu.Hostname() == "" {
		return nil, err
	}
	return pu, nil
}

func systemProxyURL(req *http.Request) (*url.URL, error) {
	if req == nil {
		return nil, nil
	}
	return proxyURLForTarget(req.URL)
}

func hasSystemProxyForURL(u *url.URL) bool {
	pu, err := proxyURLForTarget(u)
	return err == nil && pu != nil
}

// NewControlPlaneClient creates an isolated HTTP client for direct or system-proxy control-plane traffic.
// Pass totalTimeout <= 0 for large streaming downloads bounded by ctx and headerTimeout.
func NewControlPlaneClient(transport ControlPlaneTransport, headerTimeout, totalTimeout time.Duration) *http.Client {
	if headerTimeout <= 0 {
		headerTimeout = DirectRequestTimeout
	}
	var proxyFn func(*http.Request) (*url.URL, error)
	switch transport {
	case TransportSystemProxy:
		proxyFn = systemProxyURL
	case TransportLocalProxy:
		proxyFn = localProxyFromContext
	}
	tr := &http.Transport{
		Proxy:                 proxyFn,
		DialContext:           (&net.Dialer{Timeout: min(headerTimeout, 6*time.Second), KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   min(headerTimeout, 8*time.Second),
		ResponseHeaderTimeout: headerTimeout,
		ExpectContinueTimeout: time.Second,
	}
	return &http.Client{
		Timeout:       totalTimeout,
		Transport:     tr,
		CheckRedirect: noRedirect,
	}
}

func parseLocalProxyURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return ""
	}
	return u.String()
}

func buildAttemptsWithLocalProxy(rawURL, localProxy string, alternateFn func(string) string, proxyAvailable func(*url.URL) bool) ([]ControlPlaneAttempt, error) {
	clean := strings.TrimSpace(rawURL)
	u, err := url.Parse(clean)
	if err != nil || u.Hostname() == "" {
		return nil, bad("控制面地址无效")
	}
	if isLocalHost(u.Hostname()) {
		return []ControlPlaneAttempt{{URL: clean, Transport: TransportDirect}}, nil
	}
	if proxyAvailable == nil {
		proxyAvailable = hasSystemProxyForURL
	}
	attempts := make([]ControlPlaneAttempt, 0, 5)
	if lp := parseLocalProxyURL(localProxy); lp != "" && strings.EqualFold(u.Hostname(), primaryControlPlaneHost) {
		attempts = append(attempts, ControlPlaneAttempt{URL: clean, Transport: TransportLocalProxy, ProxyURL: lp})
	}
	attempts = append(attempts, ControlPlaneAttempt{URL: clean, Transport: TransportDirect})
	if proxyAvailable(u) {
		attempts = append(attempts, ControlPlaneAttempt{URL: clean, Transport: TransportSystemProxy})
	}
	if alt := alternateFn(clean); alt != "" {
		attempts = append(attempts, ControlPlaneAttempt{URL: alt, Transport: TransportDirect})
		if altU, parseErr := url.Parse(alt); parseErr == nil && proxyAvailable(altU) {
			attempts = append(attempts, ControlPlaneAttempt{URL: alt, Transport: TransportSystemProxy})
		}
	}
	return attempts, nil
}

func requestAttemptsWithLocalProxy(base, localProxy string, proxyAvailable func(*url.URL) bool) ([]ControlPlaneAttempt, error) {
	normalized, err := serverURL(base)
	if err != nil {
		return nil, err
	}
	return buildAttemptsWithLocalProxy(normalized, localProxy, alternateControlPlaneBaseURL, proxyAvailable)
}

func requestAttempts(base string, proxyAvailable func(*url.URL) bool) ([]ControlPlaneAttempt, error) {
	return requestAttemptsWithLocalProxy(base, "", proxyAvailable)
}

// DownloadAttemptsWithLocalProxy builds the idempotent fallback order for control-plane downloads,
// preferring localProxy for the primary control plane when connected.
func DownloadAttemptsWithLocalProxy(rawURL, localProxy string) ([]ControlPlaneAttempt, error) {
	return buildAttemptsWithLocalProxy(rawURL, localProxy, AlternateControlPlaneURL, nil)
}

// DownloadAttempts builds the idempotent fallback order for control-plane downloads.
func DownloadAttempts(rawURL string) ([]ControlPlaneAttempt, error) {
	return DownloadAttemptsWithLocalProxy(rawURL, "")
}

func defaultFallbackPolicy(method string) fallbackPolicy {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return fallbackFull
	default:
		return fallbackPreConnectOnly
	}
}

func defaultFallbackPolicyForRequest(method, path string) fallbackPolicy {
	if strings.EqualFold(strings.TrimSpace(method), http.MethodPost) {
		cleanPath := strings.TrimPrefix(strings.TrimSpace(path), "/")
		if cleanPath == "auth/refresh" || strings.HasPrefix(cleanPath, "auth/refresh?") {
			return fallbackPreConnectWithLocalProxy
		}
	}
	return defaultFallbackPolicy(method)
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func isTLSError(err error) bool {
	var certInvalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var unknownAuth x509.UnknownAuthorityError
	var sysRoots x509.SystemRootsError
	var verifyErr *tls.CertificateVerificationError
	var recordHdr tls.RecordHeaderError
	var alertErr tls.AlertError
	return errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &unknownAuth) ||
		errors.As(err, &sysRoots) ||
		errors.As(err, &verifyErr) ||
		errors.As(err, &recordHdr) ||
		errors.As(err, &alertErr)
}

func isPreConnectErrno(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.EHOSTDOWN) ||
		errors.Is(err, syscall.EADDRNOTAVAIL) {
		return true
	}
	if runtime.GOOS == "windows" {
		var errno syscall.Errno
		if errors.As(err, &errno) {
			switch uintptr(errno) {
			case 10049, 10050, 10051, 10061, 10064, 10065:
				return true
			}
		}
	}
	return false
}

func isPreConnectError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || isTimeoutError(err) {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return !dnsErr.IsTimeout
	}
	if isTLSError(err) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return opErr.Op == "dial" || opErr.Op == "proxyconnect"
	}
	return isPreConnectErrno(err)
}

func shouldFallback(ctx context.Context, err error, policy fallbackPolicy, wroteHeaders bool) bool {
	if err == nil || ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return false
	}
	switch policy {
	case fallbackFull:
		return true
	case fallbackPreConnectOnly, fallbackPreConnectWithLocalProxy:
		if wroteHeaders {
			return false
		}
		return isPreConnectError(err)
	default:
		return false
	}
}

func shouldFallbackAttempt(ctx context.Context, err error, policy fallbackPolicy, current, next ControlPlaneAttempt, wroteHeaders, usedLocalProxyFallback bool) (allow bool, consumesLocalProxyFallback bool) {
	if err == nil || ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return false, false
	}
	switch policy {
	case fallbackFull:
		return true, false
	case fallbackPreConnectOnly:
		if wroteHeaders {
			return false, false
		}
		return isPreConnectError(err), false
	case fallbackPreConnectWithLocalProxy:
		if usedLocalProxyFallback {
			return false, false
		}
		if !wroteHeaders && isPreConnectError(err) {
			return true, false
		}
		if current.Transport == TransportLocalProxy && next.Transport == TransportDirect {
			return true, true
		}
		return false, false
	default:
		return false, false
	}
}

// IsControlPlaneFallbackError reports whether an idempotent control-plane GET error may fall back.
func IsControlPlaneFallbackError(ctx context.Context, err error) bool {
	return shouldFallback(ctx, err, fallbackFull, false)
}

// ControlPlaneNetworkErrorMessage formats a user-friendly Chinese error for failed control-plane transport.
func ControlPlaneNetworkErrorMessage(ctx context.Context, err error, target string) string {
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return target + "请求已取消"
	}
	if isTimeoutError(err) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "连接" + target + "超时，请检查网络或代理设置后重试"
	}
	if isTLSError(err) {
		return target + "安全连接握手失败，请检查系统时间或网络代理设置"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "无法解析" + target + "域名，请检查 DNS 或网络连接"
	}
	return "无法连接" + target + "，请检查网络后重试"
}

func (c *Client) customHTTPClient() *http.Client {
	if c.http != nil && (c.http != c.defaultHTTP || c.http.Transport != c.defaultHTTPTr) {
		return c.http
	}
	return nil
}

func newControlPlaneRequest(ctx context.Context, method, fullURL, bearer string, payload []byte) (*http.Request, error) {
	var reader io.Reader
	if payload != nil {
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
	if err != nil {
		return nil, bad("控制面地址无效")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "YG-VPN/Windows")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func decodeControlPlaneResponse(resp *http.Response, out any) (err error, transportErr bool) {
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 65536))
		if readErr == nil && len(bytes.TrimSpace(raw)) > 0 {
			var failure struct {
				Error *problem `json:"error"`
			}
			if json.Unmarshal(raw, &failure) == nil && failure.Error != nil && strings.TrimSpace(failure.Error.Code) != "" {
				failure.Error.Code = strings.TrimSpace(failure.Error.Code)
				failure.Error.status = resp.StatusCode
				if failure.Error.status < 400 {
					failure.Error.status = 502
				}
				if failure.Error.Message == "" {
					failure.Error.Message = fmt.Sprintf("控制面返回 HTTP %d", resp.StatusCode)
				}
				return failure.Error, false
			}
		}
		if resp.StatusCode == http.StatusUnauthorized {
			// Non-JSON / HTML 401 (Captive Portal or proxy error page) is not a real control-plane revocation.
			// Treat as a non-terminal gateway/transport error so eligible paths can fall back without logging out.
			return gatewayUnauthorized, true
		}
		status := resp.StatusCode
		if status < 400 {
			status = 502
		}
		return &problem{status: status, Message: fmt.Sprintf("控制面返回 HTTP %d", resp.StatusCode)}, false
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, (64<<20)+1))
	if readErr != nil {
		return readErr, true
	}
	if len(data) > 64<<20 || json.Unmarshal(data, out) != nil {
		return invalidResponse, false
	}
	return nil, false
}

func (c *Client) request(ctx context.Context, base, method, path, bearer string, body, out any) error {
	return c.requestWithPolicy(ctx, base, method, path, bearer, body, out, defaultFallbackPolicyForRequest(method, path))
}

func (c *Client) requestWithPolicy(ctx context.Context, base, method, path, bearer string, body, out any, policy fallbackPolicy) error {
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	if custom := c.customHTTPClient(); custom != nil {
		req, err := newControlPlaneRequest(ctx, method, base+"/api/v1/"+path, bearer, payload)
		if err != nil {
			return err
		}
		resp, err := custom.Do(req)
		if err != nil {
			return &problem{502, "network_error", ControlPlaneNetworkErrorMessage(ctx, err, "控制面")}
		}
		err, transportErr := decodeControlPlaneResponse(resp, out)
		if transportErr {
			var p *problem
			if errors.As(err, &p) {
				return p
			}
			return invalidResponse
		}
		return err
	}
	attempts, err := requestAttemptsWithLocalProxy(base, c.localProxyURL(), c.proxyCheck)
	if err != nil {
		return err
	}
	var lastErr error
	usedLocalProxyFallback := false
	for i, attempt := range attempts {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		var wroteHeaders atomic.Bool
		reqCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			WroteHeaders: func() { wroteHeaders.Store(true) },
		})
		client := c.directHTTP
		switch attempt.Transport {
		case TransportSystemProxy:
			client = c.systemProxyHTTP
		case TransportLocalProxy:
			client = c.localProxyHTTP
			reqCtx = WithLocalProxy(reqCtx, attempt.ProxyURL)
		}
		req, reqErr := newControlPlaneRequest(reqCtx, method, attempt.URL+"/api/v1/"+path, bearer, payload)
		if reqErr != nil {
			return reqErr
		}
		resp, doErr := client.Do(req)
		if doErr != nil {
			lastErr = doErr
			if i+1 < len(attempts) {
				allow, consumes := shouldFallbackAttempt(ctx, doErr, policy, attempt, attempts[i+1], wroteHeaders.Load(), usedLocalProxyFallback)
				if allow {
					if consumes {
						usedLocalProxyFallback = true
					}
					continue
				}
			}
			break
		}
		decErr, transportErr := decodeControlPlaneResponse(resp, out)
		if decErr == nil {
			return nil
		}
		if transportErr {
			lastErr = decErr
			if i+1 < len(attempts) {
				allow, consumes := shouldFallbackAttempt(ctx, decErr, policy, attempt, attempts[i+1], true, usedLocalProxyFallback)
				if allow {
					if consumes {
						usedLocalProxyFallback = true
					}
					continue
				}
			}
			break
		}
		return decErr
	}
	var p *problem
	if errors.As(lastErr, &p) {
		return p
	}
	return &problem{502, "network_error", ControlPlaneNetworkErrorMessage(ctx, lastErr, "控制面")}
}

type loginReply struct {
	AccessToken, RefreshToken string
	User                      user
	Device                    device
}

func (v loginReply) valid() bool {
	return v.AccessToken != "" && v.RefreshToken != "" && v.User.ID != "" && v.User.Status == "active" && v.Device.ID != ""
}

func (c *Client) login(ctx context.Context, s *state, identifier, password, rawURL string, remember bool) error {
	if s.Session != nil && s.active() {
		return bad("请先退出当前账户")
	}
	if strings.TrimSpace(rawURL) == "" {
		rawURL = s.ServerURL
	}
	base, err := canonicalServerURL(rawURL)
	if err != nil {
		return err
	}
	identifier = strings.TrimSpace(identifier)
	if identifier == "" || password == "" {
		return bad("请输入账号和密码")
	}
	public, err := s.identity()
	if err != nil {
		return err
	}
	s.ServerURL = base
	s.Identifier = ""
	if remember {
		s.Identifier = identifier
	}
	s.Session = nil
	// Persist the device identity before registration.
	if err = c.save(*s, true); err != nil {
		return err
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "Windows PC"
	}
	body := map[string]string{
		"identifier": identifier, "password": password, "clientType": "windows",
		"deviceName": host, "deviceFingerprint": s.Fingerprint,
		"osVersion": osVersion(), "wgPublicKey": public,
	}
	var v loginReply
	if err = c.requestWithPolicy(ctx, base, "POST", "auth/login", "", body, &v, fallbackFull); err != nil {
		return err
	}
	if !v.valid() {
		return invalidResponse
	}
	c.bumpSessionGen()
	s.Session = &session{AccessToken: v.AccessToken, RefreshToken: v.RefreshToken, User: v.User, Device: v.Device, Devices: []device{v.Device}}
	if err = c.save(*s, true); err != nil {
		return err
	}
	return c.sync(ctx, s)
}

func (c *Client) refresh(ctx context.Context, s *state) error {
	if s.Session == nil {
		return unauthorized
	}
	startGen := c.activeWriteGen
	var v loginReply
	err := c.request(ctx, s.ServerURL, "POST", "auth/refresh", "", map[string]string{"refreshToken": s.Session.RefreshToken}, &v)
	if startGen != 0 && c.sessionGen.Load() != startGen {
		return unauthorized
	}
	var p *problem
	if errors.As(err, &p) && (p.status == 401 || p.status == 403) && strings.TrimSpace(p.Code) != "" {
		return errors.Join(err, c.clear(s))
	}
	if err != nil {
		return err
	}
	x := s.Session
	if !v.valid() || v.User.ID != x.User.ID || v.Device.ID != x.Device.ID {
		return errors.Join(invalidResponse, c.clear(s))
	}
	if len(v.User.MonthlyTraffic) == 0 {
		v.User.MonthlyTraffic = x.User.MonthlyTraffic
	}
	x.AccessToken = v.AccessToken
	x.RefreshToken = v.RefreshToken
	x.User = v.User
	x.Device = v.Device
	return c.save(*s, false)
}

func (c *Client) authenticated(ctx context.Context, s *state, method, path string, body, out any) error {
	if s.Session == nil {
		return unauthorized
	}
	send := func() error { return c.request(ctx, s.ServerURL, method, path, s.Session.AccessToken, body, out) }
	err := send()
	var p *problem
	if errors.As(err, &p) && p.status == 401 && (p.Code == "token_expired" || p.Code == "unauthorized") {
		if err = c.refresh(ctx, s); err != nil {
			return err
		}
		err = send()
	}
	if errors.As(err, &p) && (p.Code == "account_disabled" || p.Code == "account_expired" || p.Code == "token_expired" || p.Code == "unauthorized") {
		return errors.Join(err, c.clear(s))
	}
	return err
}

func (c *Client) sync(ctx context.Context, s *state) error {
	var v struct {
		User           user
		Device         device
		Devices        []device
		Nodes          []wireNode
		Subscriptions  []wireSubscription
		SyncedAt       string
		MonthlyTraffic json.RawMessage
		SyncVersion    int64
	}
	if err := c.authenticated(ctx, s, "GET", "client/sync", nil, &v); err != nil {
		return err
	}
	if v.User.ID != s.Session.User.ID || v.Device.ID != s.Session.Device.ID || v.User.Status != "active" {
		return errors.Join(invalidResponse, c.clear(s))
	}
	if v.Nodes == nil || v.Subscriptions == nil || v.Devices == nil {
		return invalidResponse
	}
	cloud := cloudSources(v.Nodes, v.Subscriptions, s.PrivateKey, v.Device, s.Session.Cloud)
	changed := !sameSources(s.Session.Cloud, cloud)
	if v.MonthlyTraffic != nil {
		v.User.MonthlyTraffic = v.MonthlyTraffic
	}
	v.User.SyncVersion = v.SyncVersion
	s.Session.User = v.User
	s.Session.Device = v.Device
	s.Session.Devices = v.Devices
	s.Session.SyncedAt = v.SyncedAt
	s.Session.Cloud = cloud
	return c.save(*s, changed)
}

func sameSources(a, b []source) bool {
	return slices.EqualFunc(a, b, func(x, y source) bool {
		return x.ID == y.ID && x.ContentHash == y.ContentHash && x.Name == y.Name && x.Status == y.Status && x.IsDefault == y.IsDefault
	})
}

func (c *Client) profile(ctx context.Context, s *state, username, avatar *string) error {
	body := map[string]string{}
	if username != nil {
		v := strings.TrimSpace(*username)
		if !nameRE.MatchString(v) {
			return bad("用户名须为 2–64 位字母、数字、点、下划线、@ 或连字符")
		}
		body["username"] = v
	}
	if avatar != nil {
		if !avatarRE.MatchString(*avatar) {
			return bad("头像编号无效")
		}
		body["avatarId"] = *avatar
	}
	if len(body) == 0 {
		return bad("请填写用户名或头像")
	}
	var out struct{ User user }
	if err := c.authenticated(ctx, s, "PATCH", "client/profile", body, &out); err != nil {
		return err
	}
	if out.User.ID != s.Session.User.ID || out.User.Status != "active" {
		return invalidResponse
	}
	if out.User.MonthlyTraffic == nil {
		out.User.MonthlyTraffic = s.Session.User.MonthlyTraffic
	}
	s.Session.User = out.User
	return c.save(*s, false)
}

func (c *Client) password(ctx context.Context, s *state, current, next string) (int, error) {
	if current == "" || len([]rune(next)) < 6 {
		return 0, bad("请输入当前密码，新密码至少 6 位")
	}
	var out struct {
		OK                  bool
		RevokedOtherDevices int
		Devices             []device
	}
	if err := c.authenticated(ctx, s, "POST", "client/password", map[string]string{"currentPassword": current, "newPassword": next}, &out); err != nil {
		return 0, err
	}
	if !out.OK || out.Devices == nil {
		return 0, invalidResponse
	}
	s.Session.Devices = out.Devices
	return out.RevokedOtherDevices, c.save(*s, false)
}

func (c *Client) revoke(ctx context.Context, s *state, id string) error {
	if !uuidRE.MatchString(id) {
		return bad("设备 ID 无效")
	}
	var out struct{ OK bool }
	if err := c.authenticated(ctx, s, "DELETE", "client/devices/"+id, nil, &out); err != nil {
		return err
	}
	if !out.OK {
		return invalidResponse
	}
	if id == s.Session.Device.ID {
		return c.clear(s)
	}
	s.Session.Devices = slices.DeleteFunc(s.Session.Devices, func(d device) bool { return d.ID == id })
	return c.save(*s, false)
}

func (c *Client) traffic(ctx context.Context, s *state, id string, rx, tx uint64) error {
	if !s.active() {
		return unauthorized
	}
	i := slices.IndexFunc(s.Session.Cloud, func(n source) bool { return n.Kind == "node" && n.ID == id })
	if i < 0 {
		return bad("节点不属于当前账户")
	}
	const max = 500_000_000_000
	if rx > max || tx > max {
		return bad("单次收发增量不能超过 500 GB")
	}
	var out struct {
		OK                       bool
		UserMonthly, NodeMonthly json.RawMessage
	}
	if err := c.authenticated(ctx, s, "POST", "client/traffic", map[string]any{"nodeId": strings.TrimPrefix(id, "node:"), "rxDelta": rx, "txDelta": tx}, &out); err != nil {
		return err
	}
	if !out.OK {
		return invalidResponse
	}
	s.Session.User.MonthlyTraffic = out.UserMonthly
	s.Session.Cloud[i].MonthlyTraffic = out.NodeMonthly
	return c.save(*s, false)
}
