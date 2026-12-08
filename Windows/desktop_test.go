package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ygvpn/windows/profiles"
)

const sampleProfile = "proxies:\n  - {name: LocalTest, type: socks5, server: 127.0.0.1, port: 12999}\nproxy-groups:\n  - {name: Route, type: select, proxies: [LocalTest]}\nrules:\n  - MATCH,Route\n"

func fixture(t *testing.T) (*desktop, *httptest.Server, string) {
	t.Helper()
	d, err := newDesktop(t.TempDir(), filepath.Join("..", "Assets"), func() {})
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the entire handler with an in-memory library on hosts without Windows DPAPI.
	d.persist = func(string, library) error { return nil }
	m := http.NewServeMux()
	d.register(m)
	s := httptest.NewUnstartedServer(nil)
	token := strings.Repeat("a", 64)
	s.Config.Handler = localHandler(s.Listener.Addr().String(), token, m)
	s.Start()
	t.Cleanup(s.Close)
	return d, s, token
}

func TestLocalSessionAndLibrary(t *testing.T) {
	d, s, token := fixture(t)
	request := func(method, path, body, auth, origin string) (int, string) {
		r, _ := http.NewRequest(method, s.URL+path, strings.NewReader(body))
		r.Header.Set("Authorization", auth)
		r.Header.Set("Content-Type", "application/json")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		resp, err := s.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	bearer := "Bearer " + token
	for _, tc := range []struct{ auth, origin string }{{"", ""}, {bearer, "https://example.org"}} {
		if code, _ := request("GET", "/api/state", "", tc.auth, tc.origin); code != 401 {
			t.Fatalf("unexpected %d", code)
		}
	}
	b, _ := json.Marshal(sourceInput{Name: "Lab", Content: sampleProfile})
	code, body := request("POST", "/api/source/import", string(b), bearer, s.URL)
	if code != 200 {
		t.Fatal(code, body)
	}
	var added struct{ ID string }
	json.Unmarshal([]byte(body), &added)
	if added.ID == "" {
		t.Fatal("missing source ID")
	}
	if code, body = request("GET", "/api/state", "", bearer, ""); code != 200 || !strings.Contains(body, "Lab") || strings.Contains(body, "12999") {
		t.Fatal(code, body)
	}
	if code, _ = request("POST", "/api/settings", `{"mixedPort":-1}`, bearer, ""); code == 200 {
		t.Fatal("invalid port saved")
	}
	if code, body = request("POST", "/api/preferences", `{"trayLatency":true}`, bearer, ""); code != 200 || !d.lib.TrayLatency || !d.lib.AutoSyncOnLaunch {
		t.Fatal(code, body)
	}
	change, _ := json.Marshal(sourceInput{ID: added.ID, Content: "invalid"})
	if code, _ = request("POST", "/api/source/replace", string(change), bearer, ""); code == 200 {
		t.Fatal("bad replacement accepted")
	}
	if d.lib.Entries[0].Data != sampleProfile {
		t.Fatal("failed import mutated previous selection")
	}
	if code, _ = request("POST", "/api/source/delete", `{"id":"`+added.ID+`"}`, bearer, ""); code != 200 || d.lib.Selected != "" {
		t.Fatal(code, d.lib.Selected)
	}
}

func TestUpdateChannel(t *testing.T) {
	makeZip := func(platform string) []byte {
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		f, err := z.Create("release.json")
		if err != nil {
			t.Fatal(err)
		}
		json.NewEncoder(f).Encode(map[string]any{"platform": platform, "version": "1.2.0", "forceUpdate": true, "assets": map[string]any{"amd64": map[string]any{"sha256": strings.Repeat("1", 64), "size": 400}}})
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	b := makeZip("windows")
	r, err := readChannel(b, "1.1.1", "amd64")
	if err != nil || !r.Available || !r.ForceUpdate {
		t.Fatal(r, err)
	}
	if r, err = readChannel(b, "1.2.0", "amd64"); err != nil || r.Available {
		t.Fatal(r, err)
	}
	if _, err = readChannel(b, "1.0.0", "arm64"); err == nil {
		t.Fatal("accepted wrong architecture")
	}
	if _, err = readChannel(makeZip("macos"), "1.0.0", "amd64"); err == nil {
		t.Fatal("accepted wrong platform")
	}
}

// Optional integration checks use the host Mihomo binary and only loopback TCP.
// No system proxy, default route, account or external node is involved.
func TestCoreLoopback(t *testing.T) {
	core := os.Getenv("YG_VERIFY_CORE")
	if core == "" {
		t.Skip("set YG_VERIFY_CORE to a host Mihomo binary")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	o := profiles.DefaultOptions()
	o.Mode = "direct"
	o.MixedPort = port
	result, err := profiles.Compile([]byte(sampleProfile), o)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, file := range []string{"country.mmdb", "geosite.dat", "geoip.metadb"} {
		b, err := os.ReadFile(filepath.Join("..", "Assets", "GeoData", file))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, file), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "config.yaml")
	if err = os.WriteFile(path, result.Config, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, core, "-d", dir, "-f", path)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); cmd.Wait() }()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "verified-through-mihomo") }))
	defer origin.Close()
	proxyServer := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))})}
	defer proxyServer.CloseIdleConnections()
	client := http.Client{Transport: proxyServer, Timeout: time.Second}
	for ctx.Err() == nil {
		r, err := client.Get(origin.URL)
		if err == nil {
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			if string(b) == "verified-through-mihomo" {
				return
			}
			t.Fatalf("unexpected HTTP %d", r.StatusCode)
		}
		time.Sleep(60 * time.Millisecond)
	}
	t.Fatal("Mihomo did not forward the loopback request")
}

func TestInteractivePreview(t *testing.T) {
	info := os.Getenv("YG_FIXTURE_URL_FILE")
	if info == "" {
		t.Skip("interactive UI verification only")
	}
	_, s, token := fixture(t)
	if err := os.WriteFile(info, []byte(s.URL+"/open#"+token), 0600); err != nil {
		t.Fatal(err)
	}
	for range 1200 {
		if _, err := os.Stat(info + ".done"); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("preview verifier timed out")
}

func TestBulkPreviewAndFailedPersistence(t *testing.T) {
	d, _, _ := fixture(t)
	data := "proxies:\n  - {name: First, type: socks5, server: 127.0.0.1, port: 12222}\n  - {name: Next, type: socks5, server: 127.0.0.1, port: 13333}\nproxy-groups:\n  - {name: Team, type: select, proxies: [First, Next]}\nrules: [\"MATCH,Team\"]"
	_, err := d.bulk(sourceInput{Name: "Team import", Content: data, ImportRules: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.lib.Entries) != 2 || d.lib.Entries[1].BatchID != d.lib.Entries[0].BatchID || d.lib.Settings.RuleSource != "clashSnapshot" {
		t.Fatal("incomplete batch")
	}
	pr, err := d.preview()
	if err != nil || len(pr.Groups) == 0 || len(pr.Rules) == 0 {
		t.Fatal(pr, err)
	}
	id := d.lib.Selected
	_, err = d.editSource(context.Background(), "package", sourceInput{ID: id})
	if err != nil {
		t.Fatal(err)
	}
	d.persist = func(string, library) error { return errors.New("simulated disk failure") }
	_, err = d.editSource(context.Background(), "drop-group", sourceInput{ID: d.lib.Entries[0].BatchID})
	if err == nil || len(d.lib.Entries) != 2 || d.lib.Selected != id {
		t.Fatal("failed deletion changed active library")
	}
}

func TestOpenPageRebrandTitle(t *testing.T) {
	_, s, _ := fixture(t)
	resp, err := s.Client().Get(s.URL + "/open")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "<title>意构加速</title>") {
		t.Fatalf("unexpected /open response (%d): %q", resp.StatusCode, string(b))
	}
}

func TestSubscriptionUpdateNeedsReconnect(t *testing.T) {
	d, _, _ := fixture(t)
	d.lib.Selected = "sub-1"
	base := `proxies:
  - {name: "剩余流量：120 GB", type: socks5, server: 127.0.0.1, port: 10001}
  - {name: "SG-01", type: socks5, server: 198.51.100.10, port: 1080}
proxy-groups:
  - {name: "Proxy", type: select, proxies: ["剩余流量：120 GB", "SG-01"]}
rules:
  - "MATCH,Proxy"
`
	infoOnly := strings.ReplaceAll(base, "剩余流量：120 GB", "剩余流量：115 GB")
	nodeChanged := strings.ReplaceAll(base, "198.51.100.10", "198.51.100.20")

	d.activeRaw = []byte(base)
	if d.subscriptionUpdateNeedsReconnect([]byte(infoOnly)) {
		t.Fatal("airport info pseudo-node rename should not require reconnect")
	}
	if !d.subscriptionUpdateNeedsReconnect([]byte(nodeChanged)) {
		t.Fatal("real proxy endpoint change must require reconnect")
	}
}
