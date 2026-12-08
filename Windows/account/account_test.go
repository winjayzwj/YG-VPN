package account

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type step struct {
	method, path, token string
	status              int
	body                any
	check               func(map[string]any)
}

// Calls are served in memory; a missing step cannot fall back to the network.
func steps(t *testing.T, c *Client, queue ...step) {
	t.Helper()
	c.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		t.Helper()
		if len(queue) == 0 {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		s := queue[0]
		queue = queue[1:]
		if r.Method != s.method || r.URL.Path != "/api/v1/"+s.path {
			t.Fatalf("request %s %s, want %s %s", r.Method, r.URL.Path, s.method, s.path)
		}
		h := ""
		if s.token != "" {
			h = "Bearer " + s.token
		}
		if r.Header.Get("Authorization") != h || r.Header.Get("Cookie") != "" {
			t.Fatal("unexpected credentials on Worker request")
		}
		if s.check != nil {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			s.check(body)
		}
		b, err := json.Marshal(s.body)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: s.status, Body: io.NopCloser(bytes.NewReader(b)), Header: http.Header{}}, nil
	})
	t.Cleanup(func() {
		if len(queue) != 0 {
			t.Errorf("%d missing requests", len(queue))
		}
	})
}

func testStore(t *testing.T) func() *Client {
	t.Helper()
	dir := t.TempDir()
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	return func() *Client {
		c, err := open(dir, func(p []byte) ([]byte, error) { return aead.Seal(nil, nil, p, nil), nil }, func(p []byte) ([]byte, error) { return aead.Open(nil, nil, p, nil) })
		if err != nil {
			t.Fatal(err)
		}
		c.http.Transport = roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("offline") })
		return c
	}
}

func localRequest(t *testing.T, c *Client, method, route string, body any, want int) []byte {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, "http://localhost/api/account/"+route, bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer LOCAL-WINDOW-TOKEN")
	r.Header.Set("Cookie", "do-not-forward=1")
	rec := httptest.NewRecorder()
	mux := http.NewServeMux()
	c.Register(mux)
	mux.ServeHTTP(rec, r)
	if rec.Code != want {
		t.Fatalf("%s: status %d; %s", route, rec.Code, rec.Body)
	}
	return rec.Body.Bytes()
}

const testYAML = "proxies:\n  - {name: example, type: socks5, server: proxy.example.org, port: 1080, username: example, password: SUB-SECRET}\n"
const deviceID = "00000000-0000-4000-8000-000000000001"

var u = user{ID: "user-1", Username: "testuser", Status: "active", MaxDevices: 3}
var dev = device{ID: deviceID, IsCurrent: true, TunnelIP: "10.66.66.8", Name: "test-device"}

func loginData(a, r string) loginReply { return loginReply{a, r, u, dev} }
func syncData(nodes, subs any) map[string]any {
	return map[string]any{"user": u, "device": dev, "devices": []device{dev}, "syncedAt": "2026-12-01T10:00:00Z", "nodes": nodes, "subscriptions": subs, "latestRelease": map[string]string{"url": "MAC-FEED"}}
}
func failure(code string) map[string]any {
	return map[string]any{"error": map[string]string{"code": code, "message": code}}
}

func TestSessionLifecycleAndSourceReconciliation(t *testing.T) {
	openStore := testStore(t)
	c := openStore()
	var pub, fp string
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wg := "[Interface]\nDNS = 1.1.1.1\n[Peer]\nPublicKey = " + base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()) + "\nEndpoint = wg.example.org:51820\nAllowedIPs = 0.0.0.0/0"
	syncBody := syncData([]wireNode{{ID: "jp", Name: "Japan", Status: "online", WireGuardConfig: wg}, {ID: "maint", Name: "Maintenance", Status: "maintenance"}}, []wireSubscription{{ID: "one", Name: "Company", RawYaml: testYAML}})
	steps(t, c, step{"POST", "auth/login", "", 200, loginData("ACCESS-1", "REFRESH-1"), func(b map[string]any) {
		pub, _ = b["wgPublicKey"].(string)
		fp, _ = b["deviceFingerprint"].(string)
		if b["clientType"] != "windows" {
			t.Fatalf("device login clientType = %v, want windows", b["clientType"])
		}
		deviceName, _ := b["deviceName"].(string)
		if !uuidRE.MatchString(fp) || deviceName == "" || b["osVersion"] != osVersion() {
			t.Fatal("missing login device identity")
		}
	}}, step{"GET", "client/sync", "ACCESS-1", 200, syncBody, nil})
	var notifications int
	c.SetOnSourcesChanged(func() { notifications++; _, _ = c.Sources() })
	localRequest(t, c, "POST", "login", map[string]any{"identifier": "testuser", "password": "LOGIN-SECRET", "remember": true}, 200)
	if c.BillingIdentity() != "user-1/"+deviceID || notifications == 0 {
		t.Fatal("missing identity or source-change notification")
	}
	items, _ := c.Sources()
	var bundle nodePackage
	if len(items) != 2 || json.Unmarshal(items["node:jp"], &bundle) != nil || bundle.Version != 1 || string(items["cloud:one"]) != testYAML {
		t.Fatal("source materialization failed")
	}
	k, err := ecdh.X25519().NewPrivateKey(c.snapshot().PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if pub != base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()) || !strings.Contains(bundle.WireGuardConfig, "PrivateKey = "+base64.StdEncoding.EncodeToString(k.Bytes())) || !strings.Contains(bundle.WireGuardConfig, "Address = 10.66.66.8/32") {
		t.Fatal("public template does not match registered device key and IP")
	}
	public := localRequest(t, c, "GET", "state", nil, 200)
	onDisk, err := os.ReadFile(c.path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"ACCESS-1", "REFRESH-1", "LOGIN-SECRET", "SUB-SECRET", fp, base64.StdEncoding.EncodeToString(k.Bytes()), "MAC-FEED"} {
		if bytes.Contains(public, []byte(secret)) || bytes.Contains(onDisk, []byte(secret)) {
			t.Fatalf("secret found in public view or on disk")
		}
	}
	c = openStore()
	localRequest(t, c, "POST", "sync", map[string]any{}, 502)
	if len(c.SourceList()) != 2 {
		t.Fatal("offline sync lost cached sources")
	}
	if err = c.ReportTrafficFor(context.Background(), "different/"+deviceID, "node:jp", 5, 7); err != nil {
		t.Fatal("old identity must be discarded")
	}
	steps(t, c, step{"POST", "client/traffic", "ACCESS-1", 401, failure("token_expired"), nil},
		step{"POST", "auth/refresh", "", 200, loginData("ACCESS-2", "REFRESH-2"), func(b map[string]any) {
			if b["refreshToken"] != "REFRESH-1" {
				t.Fatal("wrong refresh token")
			}
		}},
		step{"POST", "client/traffic", "ACCESS-2", 200, map[string]any{"ok": true, "userMonthly": map[string]int{"totalBytes": 12}, "nodeMonthly": map[string]int{"totalBytes": 12}}, func(b map[string]any) {
			if b["nodeId"] != "jp" || b["rxDelta"] != float64(5) || b["txDelta"] != float64(7) {
				t.Fatal("wrong traffic delta")
			}
		}},
		step{"POST", "client/password", "ACCESS-2", 401, failure("invalid_credentials"), nil},
		step{"PATCH", "client/profile", "ACCESS-2", 200, map[string]any{"user": u}, func(b map[string]any) {
			if b["avatarId"] != "" || len(b) != 1 {
				t.Fatal("clear avatar payload")
			}
		}},
		step{"GET", "client/sync", "ACCESS-2", 200, syncData([]wireNode{}, []wireSubscription{}), nil})
	if err = c.ReportTrafficFor(context.Background(), c.BillingIdentity(), "node:jp", 5, 7); err != nil {
		t.Fatal(err)
	}
	localRequest(t, c, "POST", "password", map[string]string{"currentPassword": "wrong", "newPassword": "longenough"}, 401)
	localRequest(t, c, "POST", "profile", map[string]string{"avatarId": ""}, 200)
	c.SetOnSourcesChanged(func() {
		notifications++
		if len(c.SourceList()) != 0 {
			t.Error("revoked source available in callback")
		}
	})
	if err = c.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(openStore().SourceList()) != 0 || c.BillingIdentity() == "" {
		t.Fatal("removed entitlement survived sync")
	}
	c.SetOnSourcesChanged(nil)
	localRequest(t, c, "POST", "subscriptions/import", map[string]string{"name": "Personal", "yaml": testYAML}, 200)
	c = openStore()
	steps(t, c, step{"GET", "client/sync", "ACCESS-2", 401, failure("token_expired"), nil}, step{"POST", "auth/refresh", "", 401, failure("token_expired"), func(b map[string]any) {
		if b["refreshToken"] != "REFRESH-2" {
			t.Fatal("rotation was not persisted")
		}
	}})
	localRequest(t, c, "POST", "sync", map[string]any{}, 401)
	c = openStore()
	if c.BillingIdentity() != "" || len(c.SourceList()) != 1 || c.SourceList()[0].Kind != "file" {
		t.Fatal("revocation did not retain only device subscriptions")
	}
	steps(t, c, step{"POST", "auth/login", "", 200, loginData("ACCESS-3", "REFRESH-3"), func(b map[string]any) {
		if b["deviceFingerprint"] != fp || b["wgPublicKey"] != pub {
			t.Fatal("device identity changed")
		}
	}}, step{"GET", "client/sync", "ACCESS-3", 200, syncBody, nil}, step{"DELETE", "client/devices/" + deviceID, "ACCESS-3", 200, map[string]any{"ok": true}, nil})
	localRequest(t, c, "POST", "login", map[string]any{"identifier": "testuser", "password": "LOGIN-SECRET"}, 200)
	localRequest(t, c, "POST", "devices/revoke", map[string]string{"id": deviceID}, 200)
	if c.BillingIdentity() != "" || len(c.SourceList()) != 1 {
		t.Fatal("self-revoke did not clear cloud data")
	}
}

func TestSubscriptionSizeBoundary(t *testing.T) {
	const limit = 16 << 20
	raw := testYAML + strings.Repeat(" ", limit+1-len(testYAML))
	var info SourceInfo
	if err := inspectYAML(raw[:limit], &info); err != nil {
		t.Fatalf("valid 16 MiB subscription rejected: %v", err)
	}
	if err := inspectYAML(raw, &info); err == nil {
		t.Fatal("accepted a subscription one byte over 16 MiB")
	}
}

func TestLocalSubscriptionsValidationAndIsolation(t *testing.T) {
	c := testStore(t)()
	localRequest(t, c, "GET", "login", nil, 405)
	localRequest(t, c, "POST", "subscriptions/import", map[string]string{"yaml": "not a subscription"}, 400)
	localRequest(t, c, "POST", "subscriptions/import", map[string]string{"yaml": "proxies: [{name: invalid, type: socks5, server: proxy.example.org, port: 70000}]"}, 400)
	localRequest(t, c, "POST", "subscriptions/import", map[string]string{"yaml": testYAML, "name": "Original"}, 200)
	list := c.SourceList()
	if len(list) != 1 || !strings.HasPrefix(list[0].ID, "local:") {
		t.Fatal("local source missing")
	}
	id := list[0].ID
	localRequest(t, c, "POST", "subscriptions/rename", map[string]string{"id": id, "name": "Renamed"}, 200)
	localRequest(t, c, "POST", "subscriptions/refresh", map[string]string{"id": id}, 400)
	localRequest(t, c, "POST", "subscriptions/delete", map[string]string{"id": "cloud:one"}, 404)
	localRequest(t, c, "POST", "subscriptions/import", map[string]string{"url": "file:///etc/passwd"}, 400)
	if _, err := publicAddresses(context.Background(), "127.0.0.1"); err == nil {
		t.Fatal("subscription allowed loopback controller")
	}
	if _, err := subURL("https://user:pw@sample.invalid/"); err == nil {
		t.Fatal("accepted credentials in URL authority")
	}
	if c.SourceList()[0].Name != "Renamed" {
		t.Fatal("failed operation modified cached subscription")
	}
	localRequest(t, c, "POST", "subscriptions/delete", map[string]string{"id": id}, 200)
	if len(c.SourceList()) != 0 {
		t.Fatal("source survived deletion")
	}
}

func TestRemoteSubscriptionKeepsPrivateURLAndLastGoodYAML(t *testing.T) {
	c := testStore(t)()
	const privateURL = "http://192.0.2.80/feed?key=SECRET-FEED-KEY"
	// The local stub is the entire network for this test. It never dials the document address.
	var badContent atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Referer") != "" || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("subscription request leaked credentials")
		}
		if r.URL.Host != "192.0.2.80" {
			t.Error("unexpected proxy destination")
		}
		if r.URL.Path == "/feed" {
			http.Redirect(w, r, "http://192.0.2.80/data", 302)
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="Example.yaml"`)
		w.Header().Set("Subscription-Userinfo", "upload=12; download=34; total=400; expire=1900000000")
		w.Header().Set("Set-Cookie", "should-never-persist=yes")
		if badContent.Load() {
			_, _ = io.WriteString(w, "not a profile")
			return
		}
		_, _ = io.WriteString(w, testYAML)
	}))
	defer proxy.Close()
	_, portText, _ := net.SplitHostPort(proxy.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	localRequest(t, c, "POST", "subscriptions/import", map[string]any{"url": privateURL, "proxyPort": port}, 200)
	list := c.SourceList()
	if len(list) != 1 || list[0].Name != "Example" || list[0].TotalBytes != 400 || list[0].Host != "192.0.2.80" {
		t.Fatal("remote subscription metadata mismatch")
	}
	response := localRequest(t, c, "GET", "subscriptions", nil, 200)
	if bytes.Contains(response, []byte("SECRET-FEED-KEY")) || bytes.Contains(response, []byte("SUB-SECRET")) {
		t.Fatal("subscription list exposed private contents")
	}
	badContent.Store(true)
	localRequest(t, c, "POST", "subscriptions/refresh", map[string]string{"id": list[0].ID}, 400)
	cache, _ := c.Sources()
	if string(cache[list[0].ID]) != testYAML {
		t.Fatal("failed refresh overwrote last good content")
	}
	badContent.Store(false)
	localRequest(t, c, "POST", "subscriptions/refresh", map[string]string{"id": list[0].ID}, 200)
	if c.SourceList()[0].ID != list[0].ID {
		t.Fatal("refresh changed stable ID")
	}
}

func TestOfflineExpiryAndLogout(t *testing.T) {
	store := testStore(t)
	c := store()
	steps(t, c, step{"POST", "auth/login", "", 200, loginData("EXAMPLE-ACCESS", "EXAMPLE-REFRESH"), nil}, step{"GET", "client/sync", "EXAMPLE-ACCESS", 200, syncData([]wireNode{}, []wireSubscription{{ID: "sub", Name: "Cloud", RawYaml: testYAML}}), nil})
	localRequest(t, c, "POST", "login", map[string]string{"identifier": "test", "password": "example"}, 200)
	c = store()
	c.SetOnSourcesChanged(func() {
		if c.BillingIdentity() != "" || len(c.SourceList()) != 0 {
			t.Error("logout callback still exposes the session")
		}
	})
	resp := localRequest(t, c, "POST", "logout", map[string]string{}, 200)
	if !bytes.Contains(resp, []byte("warning")) || store().BillingIdentity() != "" {
		t.Fatal("offline logout failed to clear the account or report remote status")
	}
	s := state{Session: &session{User: u, RefreshToken: "ygr1.1.nonce.signature", Cloud: []source{{Data: "denied"}}}}
	if s.active() || len(s.catalog()) != 0 {
		t.Fatal("expired refresh credential allowed offline use")
	}
}

func TestFailedResealCannotRestoreRevokedSources(t *testing.T) {
	store := testStore(t)
	c := store()
	localRequest(t, c, "POST", "subscriptions/import", map[string]string{"name": "Personal", "yaml": testYAML}, 200)
	steps(t, c, step{"POST", "auth/login", "", 200, loginData("old-access", "old-refresh"), nil}, step{"GET", "client/sync", "old-access", 200, syncData([]wireNode{}, []wireSubscription{{ID: "billing", Name: "Company", RawYaml: testYAML}}), nil}, step{"POST", "auth/logout", "old-access", 200, map[string]bool{"ok": true}, nil})
	localRequest(t, c, "POST", "login", map[string]string{"identifier": "test", "password": "example"}, 200)
	c.seal = func([]byte) ([]byte, error) { return nil, errors.New("temporary protection failure") }
	localRequest(t, c, "POST", "logout", map[string]string{}, 200)
	c = store()
	if c.BillingIdentity() != "" || len(c.SourceList()) != 1 || c.SourceList()[0].Name != "Personal" {
		t.Fatal("signed-out recovery lost a local subscription or restored revoked cloud credentials")
	}
}

type fakeTimeoutError struct{}

func (fakeTimeoutError) Error() string   { return "i/o timeout" }
func (fakeTimeoutError) Timeout() bool   { return true }
func (fakeTimeoutError) Temporary() bool { return true }

func jsonResp(status int, body any) *http.Response {
	b, _ := json.Marshal(body)
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(b)), Header: http.Header{"Content-Type": {"application/json"}}}
}

func openRawStore(t *testing.T) (string, func([]byte) ([]byte, error), func([]byte) ([]byte, error)) {
	t.Helper()
	dir := t.TempDir()
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	seal := func(p []byte) ([]byte, error) { return aead.Seal(nil, nil, p, nil), nil }
	unseal := func(p []byte) ([]byte, error) { return aead.Open(nil, nil, p, nil) }
	return dir, seal, unseal
}

func TestDefaultServerAndLegacyMigration(t *testing.T) {
	dir, seal, unseal := openRawStore(t)
	c, err := open(dir, seal, unseal)
	if err != nil {
		t.Fatal(err)
	}
	if c.ServerURL() != "https://vpn.zelya.ai" {
		t.Fatalf("default server = %q, want https://vpn.zelya.ai", c.ServerURL())
	}

	// Verify canonicalServerURL migrations and custom-domain preservation.
	cases := []struct {
		raw  string
		want string
	}{
		{"", "https://vpn.zelya.ai"},
		{"https://yg-vpn.juvymark1.workers.dev", "https://vpn.zelya.ai"},
		{"HTTPS://YG-VPN.JUVYMARK1.WORKERS.DEV///", "https://vpn.zelya.ai"},
		{"https://yg-vpn.juvymark1.workers.dev:443/", "https://vpn.zelya.ai"},
		{"https://VPN.ZELYA.AI/", "https://vpn.zelya.ai"},
		{"https://custom.example.com/", "https://custom.example.com"},
		{"https://yg-vpn.juvymark1.workers.dev:8443/", "https://yg-vpn.juvymark1.workers.dev:8443"},
		{"https://yg-vpn.juvymark1.workers.dev/custom/", "https://yg-vpn.juvymark1.workers.dev/custom"},
		{"http://127.0.0.1:8787/", "http://127.0.0.1:8787"},
	}
	for _, tc := range cases {
		got, err := canonicalServerURL(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("canonicalServerURL(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}

	// Alternate control plane pairs primary <-> legacy and ignores custom/local URLs.
	if got := alternateControlPlaneBaseURL("https://vpn.zelya.ai"); got != "https://yg-vpn.juvymark1.workers.dev" {
		t.Fatalf("alternate primary = %q", got)
	}
	if got := alternateControlPlaneBaseURL("https://YG-VPN.JUVYMARK1.WORKERS.DEV/"); got != "https://vpn.zelya.ai" {
		t.Fatalf("alternate legacy = %q", got)
	}
	if got := alternateControlPlaneBaseURL("https://custom.example.com"); got != "" {
		t.Fatalf("custom domain must not have alternate, got %q", got)
	}
	if got := AlternateControlPlaneURL("https://vpn.zelya.ai/api/v1/client/release/download/YG-VPN-Windows-Channel.zip?check=42"); got != "https://yg-vpn.juvymark1.workers.dev/api/v1/client/release/download/YG-VPN-Windows-Channel.zip?check=42" {
		t.Fatalf("alternate download URL = %q", got)
	}

	// Persisted legacy workers.dev and empty ServerURL migrate automatically on open().
	for _, legacy := range []string{"https://yg-vpn.juvymark1.workers.dev", "HTTPS://YG-VPN.JUVYMARK1.WORKERS.DEV/", ""} {
		d, sFn, uFn := openRawStore(t)
		raw, _ := json.Marshal(state{Version: 1, ServerURL: legacy})
		sealed, err := sFn(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(d, "account.dpapi"), sealed, 0600); err != nil {
			t.Fatal(err)
		}
		opened, err := open(d, sFn, uFn)
		if err != nil {
			t.Fatalf("open(%q) error: %v", legacy, err)
		}
		if opened.ServerURL() != "https://vpn.zelya.ai" {
			t.Fatalf("migrated ServerURL for %q = %q, want https://vpn.zelya.ai", legacy, opened.ServerURL())
		}
		// Re-open with failing seal to confirm migration was persisted on disk.
		reopened, err := open(d, func([]byte) ([]byte, error) { return nil, errors.New("read-only") }, uFn)
		if err != nil || reopened.ServerURL() != "https://vpn.zelya.ai" {
			t.Fatalf("reopen after migration = (%q, %v)", reopened.ServerURL(), err)
		}
	}

	// Persisted custom private server must remain untouched.
	customDir, sFn, uFn := openRawStore(t)
	rawCustom, _ := json.Marshal(state{Version: 1, ServerURL: "https://private.corp.example"})
	sealedCustom, _ := sFn(rawCustom)
	if err := os.WriteFile(filepath.Join(customDir, "account.dpapi"), sealedCustom, 0600); err != nil {
		t.Fatal(err)
	}
	openedCustom, err := open(customDir, sFn, uFn)
	if err != nil {
		t.Fatal(err)
	}
	if openedCustom.ServerURL() != "https://private.corp.example" {
		t.Fatalf("custom server mutated to %q", openedCustom.ServerURL())
	}

	// Signed-out fallback file migrates in memory without resurrecting account.dpapi.
	soDir, sFn, uFn := openRawStore(t)
	rawSO, _ := json.Marshal(state{Version: 1, ServerURL: "https://yg-vpn.juvymark1.workers.dev/"})
	sealedSO, _ := sFn(rawSO)
	if err := os.WriteFile(filepath.Join(soDir, "account.dpapi.signedout"), sealedSO, 0600); err != nil {
		t.Fatal(err)
	}
	openedSO, err := open(soDir, sFn, uFn)
	if err != nil {
		t.Fatal(err)
	}
	if openedSO.ServerURL() != "https://vpn.zelya.ai" {
		t.Fatalf("signedout server = %q, want https://vpn.zelya.ai", openedSO.ServerURL())
	}
	if _, err := os.Stat(filepath.Join(soDir, "account.dpapi")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("migrating signedout file must not recreate account.dpapi")
	}
}

func TestControlPlaneFallbackPlanAndProxySkipping(t *testing.T) {
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}

	// Without system proxy: skip systemProxy attempts (2 steps: primary direct -> legacy direct).
	noProxyPlan, err := requestAttempts("https://vpn.zelya.ai", nil)
	if err != nil {
		t.Fatal(err)
	}
	wantNoProxy := []ControlPlaneAttempt{
		{URL: "https://vpn.zelya.ai", Transport: TransportDirect},
		{URL: "https://yg-vpn.juvymark1.workers.dev", Transport: TransportDirect},
	}
	if !slices.Equal(noProxyPlan, wantNoProxy) {
		t.Fatalf("no-proxy plan = %+v, want %+v", noProxyPlan, wantNoProxy)
	}

	// With HTTPS_PROXY: full 4-step plan.
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:7890")
	withProxyPlan, err := requestAttempts("https://vpn.zelya.ai", nil)
	if err != nil {
		t.Fatal(err)
	}
	wantWithProxy := []ControlPlaneAttempt{
		{URL: "https://vpn.zelya.ai", Transport: TransportDirect},
		{URL: "https://vpn.zelya.ai", Transport: TransportSystemProxy},
		{URL: "https://yg-vpn.juvymark1.workers.dev", Transport: TransportDirect},
		{URL: "https://yg-vpn.juvymark1.workers.dev", Transport: TransportSystemProxy},
	}
	if !slices.Equal(withProxyPlan, wantWithProxy) {
		t.Fatalf("with-proxy plan = %+v, want %+v", withProxyPlan, wantWithProxy)
	}

	// NO_PROXY excluding primary skips only primary's systemProxy.
	t.Setenv("NO_PROXY", "vpn.zelya.ai")
	selectivePlan, err := requestAttempts("https://vpn.zelya.ai", nil)
	if err != nil {
		t.Fatal(err)
	}
	wantSelective := []ControlPlaneAttempt{
		{URL: "https://vpn.zelya.ai", Transport: TransportDirect},
		{URL: "https://yg-vpn.juvymark1.workers.dev", Transport: TransportDirect},
		{URL: "https://yg-vpn.juvymark1.workers.dev", Transport: TransportSystemProxy},
	}
	if !slices.Equal(selectivePlan, wantSelective) {
		t.Fatalf("selective NO_PROXY plan = %+v, want %+v", selectivePlan, wantSelective)
	}
	t.Setenv("NO_PROXY", "")

	// Custom server has no alternate domain.
	customPlan, err := requestAttempts("https://custom.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	wantCustom := []ControlPlaneAttempt{
		{URL: "https://custom.example.com", Transport: TransportDirect},
		{URL: "https://custom.example.com", Transport: TransportSystemProxy},
	}
	if !slices.Equal(customPlan, wantCustom) {
		t.Fatalf("custom plan = %+v, want %+v", customPlan, wantCustom)
	}

	// Loopback addresses only try direct, even when proxy env vars are set.
	for _, local := range []string{"http://127.0.0.1:8787", "http://localhost:8787", "http://[::1]:8787"} {
		plan, err := requestAttempts(local, nil)
		if err != nil {
			t.Fatalf("requestAttempts(%q) err: %v", local, err)
		}
		if len(plan) != 1 || plan[0].Transport != TransportDirect || plan[0].URL != local {
			t.Fatalf("loopback plan(%q) = %+v, want single direct attempt", local, plan)
		}
	}

	// DownloadAttempts preserves path and query across 4-step fallback.
	dlURL := "https://vpn.zelya.ai/api/v1/client/release/download/YG-VPN-Windows-Channel.zip?check=99"
	dlPlan, err := DownloadAttempts(dlURL)
	if err != nil {
		t.Fatal(err)
	}
	wantDL := []ControlPlaneAttempt{
		{URL: dlURL, Transport: TransportDirect},
		{URL: dlURL, Transport: TransportSystemProxy},
		{URL: "https://yg-vpn.juvymark1.workers.dev/api/v1/client/release/download/YG-VPN-Windows-Channel.zip?check=99", Transport: TransportDirect},
		{URL: "https://yg-vpn.juvymark1.workers.dev/api/v1/client/release/download/YG-VPN-Windows-Channel.zip?check=99", Transport: TransportSystemProxy},
	}
	if !slices.Equal(dlPlan, wantDL) {
		t.Fatalf("DownloadAttempts = %+v, want %+v", dlPlan, wantDL)
	}
}

func TestLoginTimeoutFullFallbackAcrossAllFourRoutes(t *testing.T) {
	dir, seal, unseal := openRawStore(t)
	c, err := open(dir, seal, unseal)
	if err != nil {
		t.Fatal(err)
	}
	c.proxyCheck = func(*url.URL) bool { return true }

	var trace []string
	c.directHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		trace = append(trace, "direct:"+r.URL.Host+r.URL.Path)
		if r.URL.Path == "/api/v1/auth/login" {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["identifier"] != "alice" {
				t.Fatalf("login body missing on retry: %v %+v", err, body)
			}
			if r.URL.Host == primaryControlPlaneHost {
				return nil, context.DeadlineExceeded
			}
			return nil, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
		}
		if r.URL.Path == "/api/v1/client/sync" && r.URL.Host == primaryControlPlaneHost {
			return nil, fakeTimeoutError{}
		}
		return jsonResp(200, syncData([]wireNode{}, []wireSubscription{})), nil
	})
	c.systemProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		trace = append(trace, "proxy:"+r.URL.Host+r.URL.Path)
		if r.URL.Path == "/api/v1/auth/login" {
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["identifier"] != "alice" {
				t.Fatalf("login body missing on proxy retry: %v %+v", err, body)
			}
			if r.URL.Host == primaryControlPlaneHost {
				return nil, fakeTimeoutError{}
			}
			return jsonResp(200, loginData("ACC-FALLBACK", "REF-FALLBACK")), nil
		}
		return jsonResp(200, syncData([]wireNode{}, []wireSubscription{})), nil
	})

	// Logging in with legacy workers.dev URL should migrate stored ServerURL to vpn.zelya.ai and walk all 4 steps.
	localRequest(t, c, "POST", "login", map[string]any{
		"identifier": "alice",
		"password":   "secret123",
		"serverURL":  "https://yg-vpn.juvymark1.workers.dev/",
	}, 200)

	if c.ServerURL() != "https://vpn.zelya.ai" {
		t.Fatalf("post-login ServerURL = %q, want https://vpn.zelya.ai", c.ServerURL())
	}
	wantTrace := []string{
		"direct:vpn.zelya.ai/api/v1/auth/login",
		"proxy:vpn.zelya.ai/api/v1/auth/login",
		"direct:yg-vpn.juvymark1.workers.dev/api/v1/auth/login",
		"proxy:yg-vpn.juvymark1.workers.dev/api/v1/auth/login",
		"direct:vpn.zelya.ai/api/v1/client/sync",
		"proxy:vpn.zelya.ai/api/v1/client/sync",
	}
	if !slices.Equal(trace, wantTrace) {
		t.Fatalf("fallback trace = %v, want %v", trace, wantTrace)
	}

	// Logout also uses full fallback on timeout.
	trace = nil
	c.directHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		trace = append(trace, "direct:"+r.URL.Host+r.URL.Path)
		return nil, context.DeadlineExceeded
	})
	c.systemProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		trace = append(trace, "proxy:"+r.URL.Host+r.URL.Path)
		if r.URL.Host == legacyControlPlaneHost {
			return jsonResp(200, map[string]bool{"ok": true}), nil
		}
		return nil, io.ErrUnexpectedEOF
	})
	resp := localRequest(t, c, "POST", "logout", map[string]any{}, 200)
	if bytes.Contains(resp, []byte("warning")) {
		t.Fatalf("expected logout fallback to succeed cleanly, got %s", resp)
	}
	wantLogout := []string{
		"direct:vpn.zelya.ai/api/v1/auth/logout",
		"proxy:vpn.zelya.ai/api/v1/auth/logout",
		"direct:yg-vpn.juvymark1.workers.dev/api/v1/auth/logout",
		"proxy:yg-vpn.juvymark1.workers.dev/api/v1/auth/logout",
	}
	if !slices.Equal(trace, wantLogout) {
		t.Fatalf("logout fallback trace = %v, want %v", trace, wantLogout)
	}
}

func TestNonIdempotentWritesPreConnectProtectionAndHTTPStatusNoFallback(t *testing.T) {
	setupClient := func(t *testing.T) *Client {
		t.Helper()
		dir, seal, unseal := openRawStore(t)
		c, err := open(dir, seal, unseal)
		if err != nil {
			t.Fatal(err)
		}
		c.proxyCheck = func(*url.URL) bool { return true }
		c.s.Session = &session{
			AccessToken:  "ACC-1",
			RefreshToken: "REF-1",
			User:         u,
			Device:       dev,
			Devices:      []device{dev},
			Cloud:        []source{{SourceInfo: SourceInfo{ID: "node:jp", Kind: "node", Name: "Japan", Status: "online"}, Data: "{}"}},
		}
		c.wasActive = true
		return c
	}

	// 1. Timeout / post-connect disconnect must NEVER retry non-idempotent writes.
	nonRetryableErrors := []struct {
		name string
		err  error
	}{
		{"deadline_exceeded", context.DeadlineExceeded},
		{"net_timeout", fakeTimeoutError{}},
		{"read_reset", &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}},
		{"eof", io.EOF},
		{"unexpected_eof", io.ErrUnexpectedEOF},
	}
	writeCalls := []struct {
		name string
		call func(c *Client) error
	}{
		{"traffic", func(c *Client) error { return c.ReportTrafficFor(context.Background(), c.BillingIdentity(), "node:jp", 10, 20) }},
		{"refresh", func(c *Client) error { return c.change(func(s *state) error { return c.refresh(context.Background(), s) }) }},
		{"password", func(c *Client) error {
			return c.change(func(s *state) error { _, err := c.password(context.Background(), s, "oldpw1", "newpw123"); return err })
		}},
		{"profile", func(c *Client) error {
			av := "A01"
			return c.change(func(s *state) error { return c.profile(context.Background(), s, nil, &av) })
		}},
		{"revoke", func(c *Client) error {
			return c.change(func(s *state) error { return c.revoke(context.Background(), s, deviceID) })
		}},
	}
	for _, wc := range writeCalls {
		for _, tc := range nonRetryableErrors {
			t.Run(wc.name+"/"+tc.name, func(t *testing.T) {
				c := setupClient(t)
				var calls atomic.Int32
				c.directHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
					calls.Add(1)
					return nil, tc.err
				})
				c.systemProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
					calls.Add(1)
					t.Fatalf("proxy must not be called after %s on %s", tc.name, wc.name)
					return nil, errors.New("unexpected")
				})
				if err := wc.call(c); err == nil {
					t.Fatalf("%s/%s unexpectedly succeeded", wc.name, tc.name)
				}
				if got := calls.Load(); got != 1 {
					t.Fatalf("%s/%s made %d attempts, want 1", wc.name, tc.name, got)
				}
			})
		}
	}

	// 2. Explicit pre-connect failures (DNS / dial refused / TLS handshake) MAY fall back on non-idempotent writes.
	preConnectErrors := []struct {
		name string
		err  error
	}{
		{"dns", &net.DNSError{Err: "no such host", Name: primaryControlPlaneHost}},
		{"dial_refused", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}},
		{"tls_untrusted", x509.UnknownAuthorityError{}},
		{"tls_record", tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}},
	}
	for _, tc := range preConnectErrors {
		t.Run("traffic_preconnect/"+tc.name, func(t *testing.T) {
			c := setupClient(t)
			var trace []string
			c.directHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				trace = append(trace, "direct:"+r.URL.Host)
				return nil, tc.err
			})
			c.systemProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				trace = append(trace, "proxy:"+r.URL.Host)
				if r.URL.Host == primaryControlPlaneHost {
					return nil, tc.err
				}
				return jsonResp(200, map[string]any{"ok": true, "userMonthly": map[string]int{"totalBytes": 30}, "nodeMonthly": map[string]int{"totalBytes": 30}}), nil
			})
			if err := c.ReportTrafficFor(context.Background(), c.BillingIdentity(), "node:jp", 10, 20); err != nil {
				t.Fatalf("pre-connect fallback failed for %s: %v", tc.name, err)
			}
			want := []string{"direct:vpn.zelya.ai", "proxy:vpn.zelya.ai", "direct:yg-vpn.juvymark1.workers.dev", "proxy:yg-vpn.juvymark1.workers.dev"}
			if !slices.Equal(trace, want) {
				t.Fatalf("trace(%s) = %v, want %v", tc.name, trace, want)
			}
		})
	}

	// 3. Non-2xx HTTP responses (401/403/409/429/500) must NEVER trigger fallback.
	for _, status := range []int{401, 403, 409, 429, 500} {
		t.Run("http_status_"+strconv.Itoa(status), func(t *testing.T) {
			c := setupClient(t)
			var calls atomic.Int32
			c.directHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				return jsonResp(status, failure("business_error")), nil
			})
			c.systemProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				t.Fatalf("HTTP %d must not fall back to proxy", status)
				return nil, errors.New("unexpected")
			})
			var out map[string]any
			err := c.requestWithPolicy(context.Background(), defaultServer, "POST", "auth/login", "", map[string]string{"identifier": "a"}, &out, fallbackFull)
			var p *problem
			if !errors.As(err, &p) || p.status != status {
				t.Fatalf("status %d -> err = %v", status, err)
			}
			if got := calls.Load(); got != 1 {
				t.Fatalf("HTTP %d made %d attempts, want 1", status, got)
			}
		})
	}
}

func TestLoopbackDirectBypassesBadProxyAndCanceledContextStopsFallback(t *testing.T) {
	// Point env proxies to a dead port to prove loopback directHTTP ignores proxies completely.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/auth/login":
			_ = json.NewEncoder(w).Encode(loginData("LOOP-ACC", "LOOP-REF"))
		case "/api/v1/client/sync":
			_ = json.NewEncoder(w).Encode(syncData([]wireNode{}, []wireSubscription{}))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir, seal, unseal := openRawStore(t)
	c, err := open(dir, seal, unseal)
	if err != nil {
		t.Fatal(err)
	}
	localRequest(t, c, "POST", "login", map[string]any{
		"identifier": "localuser",
		"password":   "secret123",
		"serverURL":  srv.URL,
	}, 200)
	if got := hits.Load(); got != 2 || c.ServerURL() != srv.URL {
		t.Fatalf("loopback login hits=%d serverURL=%q", got, c.ServerURL())
	}

	// Parent context cancellation must stop fallback immediately even on fallbackFull.
	c2, err := open(t.TempDir(), seal, unseal)
	if err != nil {
		t.Fatal(err)
	}
	c2.proxyCheck = func(*url.URL) bool { return true }
	var cancelCalls atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	c2.directHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		cancelCalls.Add(1)
		cancel()
		return nil, context.Canceled
	})
	c2.systemProxyHTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		cancelCalls.Add(1)
		t.Fatal("proxy must not run after parent context cancellation")
		return nil, errors.New("unexpected")
	})
	var out map[string]any
	if err := c2.requestWithPolicy(ctx, defaultServer, "GET", "client/sync", "TOK", nil, &out, fallbackFull); err == nil {
		t.Fatal("expected canceled request error")
	}
	if got := cancelCalls.Load(); got != 1 {
		t.Fatalf("canceled fallback made %d attempts, want 1", got)
	}
}
