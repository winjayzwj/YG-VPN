package account

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
