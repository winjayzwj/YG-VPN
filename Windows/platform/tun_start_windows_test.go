package platform

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Opt in on a disposable Windows desktop with the packaged Mihomo and Wintun.
// Only a TEST-NET /32 is routed through the temporary adapter.
func TestTUNWaitsForCoreStartup(t *testing.T) {
	exe := os.Getenv("YG_TUN_TEST_CORE")
	if exe == "" {
		t.Skip("set YG_TUN_TEST_CORE to the installed mihomo.exe in a disposable Windows VM")
	}
	if tunActive() {
		t.Fatal("the test requires an unused TUN adapter")
	}
	requested, release := make(chan struct{}, 1), make(chan struct{})
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case requested <- struct{}{}:
		default:
		}
		select {
		case <-release:
			fmt.Fprintln(w, "payload: [example.invalid]")
		case <-r.Context().Done():
		}
	}))
	defer provider.Close()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	data := fmt.Sprintf(`mode: rule
tun:
  enable: true
  device: '%s'
  stack: mixed
  auto-route: true
  auto-detect-interface: true
  route-address: [198.51.100.77/32]
rule-providers:
  delayed: {type: http, behavior: domain, url: '%s', path: ./delayed.yaml}
rules: [ 'RULE-SET,delayed,DIRECT', 'MATCH,DIRECT' ]
`, tunDevice, provider.URL)
	if err := os.WriteFile(cfg, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	child, err := launchTUNCore(exe, dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer child.close()
	select {
	case <-requested:
	case <-time.After(tunStartTimeout):
		t.Fatal("core did not reach rule provider initialization")
	}
	if !tunActive() || tunReady(dir) == nil {
		t.Fatal("the adapter should be up while the core is still initializing")
	}
	close(release)
	deadline := time.Now().Add(tunStartTimeout)
	for {
		if err := child.alive(); err != nil {
			t.Fatal(err)
		}
		if err := tunReady(dir); err == nil {
			return
		} else if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
