package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"

	"ygvpn/windows/account"
)

type fnRoundTrip func(*http.Request) (*http.Response, error)

func (f fnRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPropertyVersionNewerStrictWeakOrder(t *testing.T) {
	rng := rand.New(rand.NewPCG(101, 202))
	randVer := func() string {
		return fmt.Sprintf("%d.%d.%d", rng.IntN(20), rng.IntN(20), rng.IntN(20))
	}
	for range 300 {
		a, b, c := randVer(), randVer(), randVer()
		// Irreflexivity
		if newer(a, a) {
			t.Fatalf("newer(%q, %q) = true", a, a)
		}
		// Asymmetry
		if newer(a, b) && newer(b, a) {
			t.Fatalf("newer asymmetric violation for %q and %q", a, b)
		}
		// Transitivity
		if newer(a, b) && newer(b, c) && !newer(a, c) {
			t.Fatalf("newer transitivity violation: %q > %q > %q", a, b, c)
		}
	}
	invalid := []string{"", "1.0", "01.0.0", "1.0.0-beta", "v1.0.0", "1.2.3.4", "100000.0.0", "-1.0.0", "a.b.c"}
	for _, bad := range invalid {
		if newer(bad, "1.0.0") || newer("1.0.0", bad) {
			t.Fatalf("invalid version %q accepted by newer()", bad)
		}
	}
}

func TestPropertyReadChannelMalformedZip(t *testing.T) {
	makeZip := func(files map[string][]byte) []byte {
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		for name, content := range files {
			f, err := z.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.Write(content)
		}
		_ = z.Close()
		return buf.Bytes()
	}

	validPayload := func(overrides map[string]any) []byte {
		m := map[string]any{
			"platform": "windows",
			"version":  "2.0.0", "forceUpdate": false, "notes": "",
			"assets": map[string]any{
				"arm64": map[string]any{"sha256": strings.Repeat("a", 64), "size": 1024},
				"amd64": map[string]any{
					"sha256": strings.Repeat("a", 64),
					"size":   1024,
				},
			},
		}
		for k, v := range overrides {
			m[k] = v
		}
		b, _ := json.Marshal(m)
		return b
	}

	badInputs := [][]byte{
		nil,
		[]byte("not a zip"),
		makeZip(map[string][]byte{}),
		makeZip(map[string][]byte{"../release.json": validPayload(nil)}),
		makeZip(map[string][]byte{"other.json": validPayload(nil)}),
		makeZip(map[string][]byte{"release.json": validPayload(nil), "extra.txt": []byte("x")}),
		makeZip(map[string][]byte{"release.json": bytes.Repeat([]byte(" "), 70000)}),
		makeZip(map[string][]byte{"release.json": []byte("{broken json")}),
		makeZip(map[string][]byte{"release.json": validPayload(map[string]any{"platform": "linux"})}),
		makeZip(map[string][]byte{"release.json": validPayload(map[string]any{"version": "01.2.3"})}),
		makeZip(map[string][]byte{"release.json": validPayload(map[string]any{"assets": map[string]any{"amd64": map[string]any{"sha256": "deadbeef", "size": 100}}})}),
		makeZip(map[string][]byte{"release.json": validPayload(map[string]any{"assets": map[string]any{"amd64": map[string]any{"sha256": strings.Repeat("a", 64), "size": 0}}})}),
		makeZip(map[string][]byte{"release.json": validPayload(map[string]any{"assets": map[string]any{"amd64": map[string]any{"sha256": strings.Repeat("a", 64), "size": (512 << 20) + 1}}})}),
	}
	for i, raw := range badInputs {
		if _, err := readChannel(raw, "1.0.0", "amd64"); err == nil {
			t.Fatalf("malformed channel case %d unexpectedly succeeded", i)
		}
	}
}

func TestPropertyUpdaterLocalProxyAndInstallGuard(t *testing.T) {
	var trace []string
	localClient := &http.Client{Transport: fnRoundTrip(func(r *http.Request) (*http.Response, error) {
		trace = append(trace, "local:"+r.URL.Host)
		return nil, errors.New("local proxy down")
	})}
	directClient := &http.Client{Transport: fnRoundTrip(func(r *http.Request) (*http.Response, error) {
		trace = append(trace, "direct:"+r.URL.Host)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok")), Header: http.Header{}}, nil
	})}
	proxyClient := &http.Client{Transport: fnRoundTrip(func(r *http.Request) (*http.Response, error) {
		trace = append(trace, "sysproxy:"+r.URL.Host)
		return nil, errors.New("unused")
	})}

	// Connected: local proxy tried first, then falls back to direct.
	err := fetchUpdateWithFallback(context.Background(), channelURL, "http://127.0.0.1:7897", directClient, proxyClient, localClient, "update", func(resp *http.Response) (bool, error) {
		return false, nil
	})
	if err != nil {
		t.Fatalf("connected update fallback failed: %v", err)
	}
	wantConnected := []string{"local:vpn.zelya.ai", "direct:vpn.zelya.ai"}
	if !slices.Equal(trace, wantConnected) {
		t.Fatalf("connected update trace = %v, want %v", trace, wantConnected)
	}

	// Disconnected: direct tried first, local proxy never called.
	trace = nil
	err = fetchUpdateWithFallback(context.Background(), channelURL, "", directClient, proxyClient, localClient, "update", func(resp *http.Response) (bool, error) {
		return false, nil
	})
	if err != nil {
		t.Fatalf("disconnected update failed: %v", err)
	}
	if !slices.Equal(trace, []string{"direct:vpn.zelya.ai"}) {
		t.Fatalf("disconnected update trace = %v, want [direct:vpn.zelya.ai]", trace)
	}

	// Re-entrancy guard rejects concurrent install when already installing.
	var u updater
	u.latest = updateInfo{Available: true, Version: "9.9.9"}
	u.installing.Store(true)
	if err := u.install(context.Background()); err == nil || !strings.Contains(err.Error(), "更新正在进行中") {
		t.Fatalf("expected re-entrancy rejection, got %v", err)
	}
}

func TestPropertyLocalHandlerSecurity(t *testing.T) {
	_, s, token := fixture(t)
	bearer := "Bearer " + token

	do := func(method, path, body string, headers map[string]string, hostOverride string) int {
		req, err := http.NewRequest(method, s.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if hostOverride != "" {
			req.Host = hostOverride
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := s.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	// Wrong Host -> 403
	if code := do("GET", "/api/state", "", map[string]string{"Authorization": bearer}, "evil.example.com"); code != 403 {
		t.Fatalf("wrong host returned %d, want 403", code)
	}
	// Sec-Fetch-Site cross-site and same-site -> 401
	for _, sfs := range []string{"cross-site", "same-site"} {
		if code := do("GET", "/api/state", "", map[string]string{"Authorization": bearer, "Sec-Fetch-Site": sfs}, ""); code != 401 {
			t.Fatalf("Sec-Fetch-Site=%q returned %d, want 401", sfs, code)
		}
	}
	// Sec-Fetch-Site same-origin and none -> 200
	for _, sfs := range []string{"same-origin", "none", ""} {
		if code := do("GET", "/api/state", "", map[string]string{"Authorization": bearer, "Sec-Fetch-Site": sfs}, ""); code != 200 {
			t.Fatalf("Sec-Fetch-Site=%q returned %d, want 200", sfs, code)
		}
	}
	// Content-Type normalization (uppercase + whitespace + charset) -> 200
	if code := do("POST", "/api/preferences", `{"trayLatency":true}`, map[string]string{
		"Authorization": bearer,
		"Content-Type":  "  APPLICATION/JSON ; charset=utf-8",
	}, ""); code != 200 {
		t.Fatalf("normalized Content-Type returned %d, want 200", code)
	}
	// Non-JSON Content-Type -> 415
	if code := do("POST", "/api/preferences", `{}`, map[string]string{
		"Authorization": bearer,
		"Content-Type":  "text/plain",
	}, ""); code != 415 {
		t.Fatalf("text/plain returned %d, want 415", code)
	}
	// Non-import route rejects >256 KiB body
	oversized := `{"trayLatency":true,"pad":"` + strings.Repeat("a", 300<<10) + `"}`
	if code := do("POST", "/api/preferences", oversized, map[string]string{
		"Authorization": bearer,
		"Content-Type":  "application/json",
	}, ""); code == 200 {
		t.Fatalf("oversized /api/preferences unexpectedly returned 200")
	}
	// Import route accepts >256 KiB payload (valid YAML padded with comments)
	largeYAML := sampleProfile + "#" + strings.Repeat("x", 300<<10) + "\n"
	payload, _ := json.Marshal(sourceInput{Name: "LargeSub", Content: largeYAML})
	if code := do("POST", "/api/source/import", string(payload), map[string]string{
		"Authorization": bearer,
		"Content-Type":  "application/json",
	}, ""); code != 200 {
		t.Fatalf("valid >256 KiB import returned %d, want 200", code)
	}
}

func TestPropertyLibraryFetchSubscriptionSSRF(t *testing.T) {
	ssrfTargets := []string{
		"http://127.0.0.1:8080/sub",
		"http://[::1]:8080/sub",
		"http://169.254.169.254/latest/meta-data",
		"http://10.0.0.1/sub",
		"http://172.16.0.1/sub",
		"http://192.168.1.1/sub",
		"http://100.64.0.1/sub",
		"http://0.0.0.1/sub",
		"http://[::ffff:127.0.0.1]/sub",
	}
	for _, raw := range ssrfTargets {
		for _, port := range []int{0, 7897} {
			if _, _, _, err := fetchSubscription(context.Background(), raw, port); err == nil {
				t.Fatalf("fetchSubscription(%q, port=%d) allowed SSRF target", raw, port)
			}
		}
	}
	// Verify exported account helper matches.
	if err := account.ValidatePublicHost(context.Background(), "127.0.0.1"); err == nil {
		t.Fatal("ValidatePublicHost allowed loopback")
	}
}
