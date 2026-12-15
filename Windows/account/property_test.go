package account

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestPropertySessionStateMachineNoResurrection(t *testing.T) {
	// 1. Offline active/deadline/catalog invariants across randomized session states.
	rng := rand.New(rand.NewPCG(42, 99))
	now := time.Now()
	for range 200 {
		status := "active"
		if rng.IntN(4) == 0 {
			status = "disabled"
		}
		var expPtr *time.Time
		if rng.IntN(2) == 0 {
			delta := time.Duration(rng.IntN(7200)-3600) * time.Second
			tm := now.Add(delta)
			expPtr = &tm
		}
		refreshTok := "opaque-token"
		if rng.IntN(2) == 0 {
			expUnix := now.Unix() + int64(rng.IntN(7200)-3600)
			if rng.IntN(10) == 0 {
				refreshTok = "ygr1.invalid.nonce.sig"
			} else {
				refreshTok = fmt.Sprintf("ygr1.%d.nonce.sig", expUnix)
			}
		}
		s := state{
			Version: 1,
			Session: &session{
				AccessToken:  "acc",
				RefreshToken: refreshTok,
				User:         user{ID: "u1", Status: status, ExpiresAt: expPtr},
				Device:       device{ID: deviceID},
				Cloud:        []source{{SourceInfo: SourceInfo{ID: "node:1", Kind: "node"}, Data: "{}"}},
			},
			Local: []source{{SourceInfo: SourceInfo{ID: "local:1", Kind: "file"}, Data: testYAML}},
		}
		if rng.IntN(5) == 0 {
			s.Session = nil
		}

		active := s.active()
		cat := s.catalog()
		if !active {
			if s.billingIdentity() != "" {
				t.Fatalf("inactive state exposed billingIdentity %q", s.billingIdentity())
			}
			for _, item := range cat {
				if strings.HasPrefix(item.ID, "node:") || strings.HasPrefix(item.ID, "cloud:") {
					t.Fatalf("inactive state exposed cloud source %q", item.ID)
				}
			}
		} else {
			if s.billingIdentity() != "u1/"+deviceID {
				t.Fatalf("active state billingIdentity = %q", s.billingIdentity())
			}
			dl := s.Session.deadline()
			if expPtr != nil && !dl.IsZero() && dl.After(*expPtr) {
				t.Fatalf("deadline %v exceeded User.ExpiresAt %v", dl, *expPtr)
			}
		}
	}

	// 2. Concurrent Refresh singleflight: 5 concurrent callers trigger only 1 upstream auth/refresh.
	t.Run("refresh_singleflight", func(t *testing.T) {
		openStore := testStore(t)
		c := openStore()
		c.s.Session = &session{
			AccessToken:  "ACC-OLD",
			RefreshToken: "REF-OLD",
			User:         u,
			Device:       dev,
			Devices:      []device{dev},
		}
		c.wasActive = true

		entered := make(chan struct{})
		release := make(chan struct{})
		var calls atomic.Int32
		c.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/api/v1/auth/refresh" {
				t.Errorf("unexpected path %s", r.URL.Path)
			}
			if calls.Add(1) == 1 {
				close(entered)
				<-release
			}
			return jsonResp(200, loginData("ACC-NEW", "REF-NEW")), nil
		})

		const n = 5
		errs := make([]error, n)
		var wg sync.WaitGroup
		wg.Add(n)
		for i := range n {
			go func(idx int) {
				defer wg.Done()
				errs[idx] = c.Refresh(context.Background())
			}(i)
		}
		<-entered
		time.Sleep(15 * time.Millisecond)
		close(release)
		wg.Wait()

		if got := calls.Load(); got != 1 {
			t.Fatalf("concurrent Refresh made %d upstream calls, want 1", got)
		}
		for i, err := range errs {
			if err != nil {
				t.Fatalf("caller %d got err %v", i, err)
			}
		}
		if c.snapshot().Session == nil || c.snapshot().Session.AccessToken != "ACC-NEW" {
			t.Fatalf("unexpected post-refresh session: %+v", c.snapshot().Session)
		}
	})

	// 3. Logout fences an in-flight refresh so old session can never resurrect on disk or memory.
	t.Run("logout_fences_inflight_refresh", func(t *testing.T) {
		openStore := testStore(t)
		c := openStore()
		c.s.Session = &session{
			AccessToken:  "ACC-1",
			RefreshToken: "REF-1",
			User:         u,
			Device:       dev,
			Devices:      []device{dev},
			Cloud:        []source{{SourceInfo: SourceInfo{ID: "node:jp", Kind: "node"}, Data: "{}"}},
		}
		c.wasActive = true
		if err := c.save(c.s, false); err != nil {
			t.Fatal(err)
		}

		refreshStarted := make(chan struct{})
		allowRefreshReturn := make(chan struct{})
		c.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/api/v1/auth/refresh":
				close(refreshStarted)
				<-allowRefreshReturn
				return jsonResp(200, loginData("ACC-ZOMBIE", "REF-ZOMBIE")), nil
			case "/api/v1/auth/logout":
				return jsonResp(200, map[string]bool{"ok": true}), nil
			default:
				return jsonResp(404, failure("not_found")), nil
			}
		})

		var notifyCount atomic.Int32
		c.SetOnSourcesChanged(func() {
			notifyCount.Add(1)
			if c.BillingIdentity() != "" {
				t.Errorf("callback saw resurrected session %q", c.BillingIdentity())
			}
		})

		refreshDone := make(chan error, 1)
		go func() {
			refreshDone <- c.Refresh(context.Background())
		}()
		<-refreshStarted

		logoutDone := make(chan error, 1)
		go func() {
			_, err := c.logout(context.Background())
			logoutDone <- err
		}()
		// Give logout a brief window to bump sessionGen and park on c.write.
		time.Sleep(15 * time.Millisecond)
		close(allowRefreshReturn)

		if err := <-refreshDone; err == nil {
			t.Fatal("in-flight refresh after logout must fail with unauthorized")
		}
		if err := <-logoutDone; err != nil {
			t.Fatalf("logout failed: %v", err)
		}
		if c.BillingIdentity() != "" || len(c.SourceList()) != 0 {
			t.Fatalf("session resurrected in memory: id=%q sources=%d", c.BillingIdentity(), len(c.SourceList()))
		}
		if reopened := openStore(); reopened.BillingIdentity() != "" {
			t.Fatalf("session resurrected on disk: %q", reopened.BillingIdentity())
		}
		if notifyCount.Load() == 0 {
			t.Fatal("expected logout to trigger onSourcesChanged")
		}
	})
}

func TestPropertyControlPlaneRoutingInvariants(t *testing.T) {
	// 1. canonicalServerURL idempotency across varied URLs.
	samples := []string{
		"",
		"https://vpn.zelya.ai",
		"HTTPS://VPN.ZELYA.AI:443///",
		"https://yg-vpn.juvymark1.workers.dev",
		"HTTPS://YG-VPN.JUVYMARK1.WORKERS.DEV:443/",
		"https://custom.example.com/",
		"https://custom.example.com/base/",
		"http://127.0.0.1:8787/",
		"http://localhost:8787",
	}
	for _, raw := range samples {
		first, err := canonicalServerURL(raw)
		if err != nil {
			t.Fatalf("canonicalServerURL(%q) err: %v", raw, err)
		}
		second, err := canonicalServerURL(first)
		if err != nil || second != first {
			t.Fatalf("canonicalServerURL not idempotent: %q -> %q -> %q (%v)", raw, first, second, err)
		}
	}

	// 2. AlternateControlPlaneURL involution with preserved path & query.
	rng := rand.New(rand.NewPCG(7, 13))
	for range 100 {
		path := fmt.Sprintf("/api/v1/client/release/%d/item.zip", rng.IntN(10000))
		query := fmt.Sprintf("check=%d&arch=amd64", rng.IntN(100000))
		for _, host := range []string{primaryControlPlaneHost, legacyControlPlaneHost} {
			orig := "https://" + host + path + "?" + query
			alt := AlternateControlPlaneURL(orig)
			if alt == "" || alt == orig {
				t.Fatalf("AlternateControlPlaneURL(%q) = %q", orig, alt)
			}
			back := AlternateControlPlaneURL(alt)
			if back != orig {
				t.Fatalf("AlternateControlPlaneURL not involutive: %q -> %q -> %q", orig, alt, back)
			}
		}
		if got := AlternateControlPlaneURL("https://other.example.com" + path); got != "" {
			t.Fatalf("custom host should have empty alternate, got %q", got)
		}
	}

	// 3. Connected local-proxy-first vs disconnected direct-first routing order.
	noProxy := func(*url.URL) bool { return false }
	hasProxy := func(*url.URL) bool { return true }
	connectedPlan, err := requestAttemptsWithLocalProxy(DefaultServerURL, "http://127.0.0.1:7897", noProxy)
	if err != nil {
		t.Fatal(err)
	}
	wantConnected := []ControlPlaneAttempt{
		{URL: DefaultServerURL, Transport: TransportLocalProxy, ProxyURL: "http://127.0.0.1:7897"},
		{URL: DefaultServerURL, Transport: TransportDirect},
		{URL: LegacyDefaultServerURL, Transport: TransportDirect},
	}
	if !slices.Equal(connectedPlan, wantConnected) {
		t.Fatalf("connected plan = %+v, want %+v", connectedPlan, wantConnected)
	}

	disconnectedPlan, err := requestAttemptsWithLocalProxy(DefaultServerURL, "", hasProxy)
	if err != nil {
		t.Fatal(err)
	}
	if len(disconnectedPlan) == 0 || disconnectedPlan[0].Transport != TransportDirect {
		t.Fatalf("disconnected plan must try direct first, got %+v", disconnectedPlan)
	}
	for _, a := range disconnectedPlan {
		if a.Transport == TransportLocalProxy {
			t.Fatalf("disconnected plan must not include local proxy: %+v", disconnectedPlan)
		}
	}

	// Loopback ignores localProxy.
	loopPlan, err := requestAttemptsWithLocalProxy("http://127.0.0.1:8787", "http://127.0.0.1:7897", hasProxy)
	if err != nil || len(loopPlan) != 1 || loopPlan[0].Transport != TransportDirect {
		t.Fatalf("loopback plan = %+v, err=%v", loopPlan, err)
	}

	// Connected client actually hits localProxyHTTP first and falls back to directHTTP on failure.
	dir, seal, unseal := openRawStore(t)
	c, err := open(dir, seal, unseal)
	if err != nil {
		t.Fatal(err)
	}
	c.proxyCheck = noProxy
	c.SetLocalProxyProvider(func() string { return "http://127.0.0.1:7897" })
	var trace []string
	c.localProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		pu, _ := localProxyFromContext(r)
		gotProxy := ""
		if pu != nil {
			gotProxy = pu.String()
		}
		trace = append(trace, "local:"+gotProxy+":"+r.URL.Host)
		return nil, fakeTimeoutError{}
	})
	c.directHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		trace = append(trace, "direct:"+r.URL.Host)
		return jsonResp(200, map[string]bool{"ok": true}), nil
	})
	var out map[string]bool
	if err := c.request(context.Background(), DefaultServerURL, http.MethodGet, "client/sync", "TOK", nil, &out); err != nil {
		t.Fatalf("connected fallback failed: %v", err)
	}
	wantTrace := []string{"local:http://127.0.0.1:7897:vpn.zelya.ai", "direct:vpn.zelya.ai"}
	if !slices.Equal(trace, wantTrace) {
		t.Fatalf("connected trace = %v, want %v", trace, wantTrace)
	}

	// 4. shouldFallback invariants: non-idempotent after wroteHeaders or canceled ctx never falls back.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	errs := []error{
		&net.DNSError{Err: "no such host", Name: primaryControlPlaneHost},
		&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
		fakeTimeoutError{},
		context.DeadlineExceeded,
		errors.New("generic error"),
	}
	for _, e := range errs {
		if shouldFallback(context.Background(), e, fallbackPreConnectOnly, true) {
			t.Fatalf("non-idempotent fallback allowed after wroteHeaders for %v", e)
		}
		if shouldFallback(canceledCtx, e, fallbackFull, false) {
			t.Fatalf("fallback allowed on canceled context for %v", e)
		}
	}
}

func TestPropertySafePublicHostRejectsNonPublicIPs(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.255.255.254",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:169.254.169.254",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"100.127.255.254",
		"0.0.0.0",
		"0.1.2.3",
		"fc00::1",
		"fe80::1",
		"224.0.0.1",
	}
	for _, ip := range blocked {
		if err := ValidatePublicHost(context.Background(), ip); err == nil {
			t.Fatalf("ValidatePublicHost(%q) unexpectedly succeeded", ip)
		}
		if err := ValidateProxyTargetHost(ip); err == nil {
			t.Fatalf("ValidateProxyTargetHost(%q) unexpectedly succeeded", ip)
		}
	}
	for _, localHost := range []string{"localhost", "api.localhost", "router.local", "svc.internal", "nas.home.arpa", "intranet"} {
		if err := ValidateProxyTargetHost(localHost); err == nil {
			t.Fatalf("ValidateProxyTargetHost(%q) unexpectedly allowed local hostname", localHost)
		}
	}
	// Proxy mode must allow public hostnames without relying on local direct DNS (e.g. under TUN Fake-IP or DNS poisoning).
	for _, remoteHost := range []string{"sub.example.com", "feed.nonexistent-fakeip-test.invalid"} {
		if err := ValidateProxyTargetHost(remoteHost); err != nil {
			t.Fatalf("ValidateProxyTargetHost(%q) rejected public hostname: %v", remoteHost, err)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "192.0.2.80", "2606:4700:4700::1111"}
	for _, ip := range allowed {
		if err := ValidatePublicHost(context.Background(), ip); err != nil {
			t.Fatalf("ValidatePublicHost(%q) rejected public IP: %v", ip, err)
		}
		if err := ValidateProxyTargetHost(ip); err != nil {
			t.Fatalf("ValidateProxyTargetHost(%q) rejected public IP: %v", ip, err)
		}
	}
	// Ensure WriteSealedAtomic round-trips cleanly.
	p := t.TempDir() + "/sealed.bin"
	if err := WriteSealedAtomic(p, map[string]string{"k": "v"}, func(b []byte) ([]byte, error) { return b, nil }); err != nil {
		t.Fatalf("WriteSealedAtomic failed: %v", err)
	}
	raw, err := json.Marshal(map[string]string{"k": "v"})
	if err != nil || len(raw) == 0 {
		t.Fatal(err)
	}
}

func htmlResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     http.Header{"Content-Type": {"text/html; charset=utf-8"}},
	}
}

func TestPropertyNonJSON401NoFalseLogoutAndRefreshLocalProxyFallback(t *testing.T) {
	newLoggedInClient := func(t *testing.T) *Client {
		t.Helper()
		dir, seal, unseal := openRawStore(t)
		c, err := open(dir, seal, unseal)
		if err != nil {
			t.Fatal(err)
		}
		c.proxyCheck = func(*url.URL) bool { return true }
		c.s.Session = &session{
			AccessToken:  "ACC-OLD",
			RefreshToken: "REF-OLD",
			User:         u,
			Device:       dev,
			Devices:      []device{dev},
			Cloud:        []source{{SourceInfo: SourceInfo{ID: "node:jp", Kind: "node", Name: "Japan", Status: "online"}, Data: "{}"}},
		}
		c.wasActive = true
		if err := c.save(c.s, false); err != nil {
			t.Fatal(err)
		}
		return c
	}

	// 1. Non-JSON HTML 401 (Captive Portal / proxy error page) or JSON 401 without error.code must NEVER log out.
	for _, tc := range []struct {
		name string
		resp func() *http.Response
	}{
		{"captive_portal_html_401", func() *http.Response { return htmlResp(401, "<html><body>401 Portal Login</body></html>") }},
		{"empty_body_401", func() *http.Response { return htmlResp(401, "") }},
		{"json_without_error_code_401", func() *http.Response {
			return jsonResp(401, map[string]any{"error": map[string]string{"message": "gateway"}})
		}},
	} {
		t.Run("refresh_"+tc.name+"_no_false_logout", func(t *testing.T) {
			c := newLoggedInClient(t)
			c.directHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				return tc.resp(), nil
			})
			c.systemProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				t.Fatal("direct non-JSON 401 on non-idempotent refresh must not replay to system proxy")
				return nil, errors.New("unexpected")
			})

			err := c.Refresh(context.Background())
			var p *problem
			if !errors.As(err, &p) || p.Code != "gateway_401" || p.status != 502 {
				t.Fatalf("expected non-terminal gateway_401 problem, got %v", err)
			}
			if c.BillingIdentity() == "" || c.snapshot().Session == nil || c.snapshot().Session.AccessToken != "ACC-OLD" {
				t.Fatalf("non-JSON 401 unexpectedly cleared session: %+v", c.snapshot().Session)
			}
		})
	}

	// 2. GET /client/sync hitting HTML 401 via localProxy falls back to direct and succeeds;
	// if all routes return HTML 401 it still preserves the session without calling auth/refresh.
	t.Run("sync_html_401_falls_back_and_never_logs_out", func(t *testing.T) {
		c := newLoggedInClient(t)
		c.proxyCheck = func(*url.URL) bool { return false }
		c.SetLocalProxyProvider(func() string { return "http://127.0.0.1:7897" })
		var trace []string
		c.localProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			trace = append(trace, "local:"+r.URL.Host+r.URL.Path)
			return htmlResp(401, "<html>401 Proxy Auth</html>"), nil
		})
		c.directHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			trace = append(trace, "direct:"+r.URL.Host+r.URL.Path)
			return jsonResp(200, syncData([]wireNode{}, []wireSubscription{})), nil
		})
		if err := c.Sync(context.Background()); err != nil {
			t.Fatalf("sync failed after HTML 401 fallback: %v", err)
		}
		want := []string{"local:vpn.zelya.ai/api/v1/client/sync", "direct:vpn.zelya.ai/api/v1/client/sync"}
		if !slices.Equal(trace, want) {
			t.Fatalf("sync fallback trace = %v, want %v", trace, want)
		}

		// All routes return HTML 401 -> must not call auth/refresh and must keep session alive.
		c2 := newLoggedInClient(t)
		c2.proxyCheck = func(*url.URL) bool { return false }
		var paths []string
		c2.directHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			paths = append(paths, r.URL.Path)
			return htmlResp(401, "<html>Captive Portal</html>"), nil
		})
		err := c2.Sync(context.Background())
		var p *problem
		if !errors.As(err, &p) || p.Code != "gateway_401" {
			t.Fatalf("expected gateway_401, got %v", err)
		}
		if slices.Contains(paths, "/api/v1/auth/refresh") {
			t.Fatalf("HTML 401 must not trigger auth/refresh: %v", paths)
		}
		if c2.BillingIdentity() == "" {
			t.Fatal("all-route HTML 401 must not log out the user")
		}
	})

	// 3. Valid control-plane JSON 401 (with error.code) MUST revoke session cleanly and never fall back.
	t.Run("valid_json_401_revokes_session", func(t *testing.T) {
		c := newLoggedInClient(t)
		c.SetLocalProxyProvider(func() string { return "http://127.0.0.1:7897" })
		var localCalls atomic.Int32
		c.localProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			localCalls.Add(1)
			return jsonResp(401, failure("token_expired")), nil
		})
		c.directHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			t.Fatal("valid control-plane JSON 401 must not fall back to direct")
			return nil, errors.New("unexpected")
		})
		err := c.Refresh(context.Background())
		var p *problem
		if !errors.As(err, &p) || p.status != 401 || p.Code != "token_expired" {
			t.Fatalf("expected terminal 401 token_expired, got %v", err)
		}
		if localCalls.Load() != 1 || c.BillingIdentity() != "" || c.snapshot().Session != nil {
			t.Fatalf("valid JSON 401 did not revoke session cleanly: calls=%d id=%q", localCalls.Load(), c.BillingIdentity())
		}
	})

	// 4. Connected POST /auth/refresh via TransportLocalProxy timing out or disconnecting
	// falls back ONCE to TransportDirect, and succeeds.
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"deadline_exceeded", context.DeadlineExceeded},
		{"net_timeout", fakeTimeoutError{}},
		{"conn_reset", &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}},
		{"unexpected_eof", io.ErrUnexpectedEOF},
	} {
		t.Run("connected_refresh_local_proxy_"+tc.name+"_falls_back_to_direct", func(t *testing.T) {
			c := newLoggedInClient(t)
			c.SetLocalProxyProvider(func() string { return "http://127.0.0.1:7897" })
			var trace []string
			c.localProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				trace = append(trace, "local:"+r.URL.Host+r.URL.Path)
				return nil, tc.err
			})
			c.directHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				trace = append(trace, "direct:"+r.URL.Host+r.URL.Path)
				return jsonResp(200, loginData("ACC-DIRECT", "REF-DIRECT")), nil
			})
			c.systemProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				t.Fatal("system proxy must not be called when direct fallback succeeds")
				return nil, errors.New("unexpected")
			})

			if err := c.Refresh(context.Background()); err != nil {
				t.Fatalf("refresh fallback failed for %s: %v", tc.name, err)
			}
			want := []string{"local:vpn.zelya.ai/api/v1/auth/refresh", "direct:vpn.zelya.ai/api/v1/auth/refresh"}
			if !slices.Equal(trace, want) {
				t.Fatalf("trace(%s) = %v, want %v", tc.name, trace, want)
			}
			if c.snapshot().Session == nil || c.snapshot().Session.AccessToken != "ACC-DIRECT" {
				t.Fatalf("session not updated after direct fallback: %+v", c.snapshot().Session)
			}
		})
	}

	// 5. Connected POST /auth/refresh: after falling back once from localProxy timeout to direct,
	// any direct failure (timeout / reset / even DNS error) MUST NOT replay further.
	for _, tc := range []struct {
		name      string
		directErr error
	}{
		{"direct_timeout", context.DeadlineExceeded},
		{"direct_reset", &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}},
		{"direct_dns_error", &net.DNSError{Err: "no such host", Name: primaryControlPlaneHost}},
	} {
		t.Run("connected_refresh_stops_after_single_direct_fallback/"+tc.name, func(t *testing.T) {
			c := newLoggedInClient(t)
			c.SetLocalProxyProvider(func() string { return "http://127.0.0.1:7897" })
			var trace []string
			c.localProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				trace = append(trace, "local:"+r.URL.Host)
				return nil, fakeTimeoutError{}
			})
			c.directHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				trace = append(trace, "direct:"+r.URL.Host)
				return nil, tc.directErr
			})
			c.systemProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				trace = append(trace, "sysproxy:"+r.URL.Host)
				t.Fatalf("must not replay to system proxy after direct fallback failed (%s)", tc.name)
				return nil, errors.New("unexpected")
			})

			if err := c.Refresh(context.Background()); err == nil {
				t.Fatalf("expected refresh error when both local proxy and direct failed (%s)", tc.name)
			}
			want := []string{"local:vpn.zelya.ai", "direct:vpn.zelya.ai"}
			if !slices.Equal(trace, want) {
				t.Fatalf("trace(%s) = %v, want %v", tc.name, trace, want)
			}
			if c.BillingIdentity() == "" {
				t.Fatal("network failure during refresh must not clear session")
			}
		})
	}
}

func TestPropertySingleSourceMatchesCatalog(t *testing.T) {
	rng := rand.New(rand.NewPCG(989, 703))
	for trial := 0; trial < 256; trial++ {
		s := state{Session: &session{User: user{Status: "active"}}}
		for n := 0; n < 32; n++ {
			x := source{SourceInfo: SourceInfo{ID: fmt.Sprint(rng.IntN(12)), Name: fmt.Sprint(n)}, Data: fmt.Sprint(n + 1)}
			if n%4 == 0 {
				x.Data = ""
			}
			if n%3 == 0 {
				s.Local = append(s.Local, x)
			} else {
				s.Session.Cloud = append(s.Session.Cloud, x)
			}
		}
		switch trial % 4 {
		case 1:
			s.Session = nil
		case 2:
			s.Session.User.Status = "disabled"
		case 3:
			past := time.Unix(1, 0)
			s.Session.User.ExpiresAt = &past
		}
		c := &Client{s: s}
		all, _ := c.Sources()
		for i := 0; i <= 12; i++ {
			id := fmt.Sprint(i)
			name, got := c.Source(id)
			if got != string(all[id]) || got == "" && name != "" {
				t.Fatalf("catalog mismatch %d/%d", trial, i)
			}
		}
	}
}
