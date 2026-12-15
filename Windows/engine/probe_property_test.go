package engine

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPropertySelectorReplacesEvidence(t *testing.T) {
	for _, kind := range []string{"Selector", "URLTest", "Fallback"} {
		for scenario := 0; scenario < 3; scenario++ {
			fallback := scenario == 0
			var changed atomic.Bool
			var exits atomic.Int32
			e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/proxies/main" {
					id, name := "11111111-1111-1111-1111-111111111111", "leaf"
					if changed.Load() {
						if scenario != 2 {
							id = "22222222-2222-2222-2222-222222222222"
						}
						if fallback {
							name = "DIRECT"
						}
					}
					if name == "DIRECT" {
						return healthResponse(`{"reason":"direct_selection"}`)
					}
					return healthResponse(fmt.Sprintf(`{"now":"%s","pin":"%s","stamp":"%s:%s:%t"}`, name, id, kind, id, changed.Load() && scenario == 2))
				}
				if r.URL.Host == "controller.invalid" {
					return healthResponse(`{"delay":8}`)
				}
				exits.Add(1)
				ip := "1.1.1.1"
				if changed.Load() {
					ip = "8.8.4.4"
				}
				return healthResponse("ip=" + ip)
			})
			s.routeRoot = "main"
			s.primary = "main"
			waitHealth(t, e.requestProbe(s, probeRegular))
			if !e.Status().ExitVerified {
				t.Fatal("unstable control")
			}
			changed.Store(true)
			e.checkRoute(s)
			e.mu.RLock()
			done := s.probeDone
			e.mu.RUnlock()
			if done != nil {
				waitHealth(t, done)
			}
			st := e.Status()
			if fallback && (st.ExitVerified || exits.Load() != 1) || !fallback && (st.ExitIP != "8.8.4.4" || exits.Load() != 2) {
				t.Errorf("%s direct=%v stale proof", kind, fallback)
			}
		}
	}
}

func TestPropertyFailedSelectionCannotPublishCache(t *testing.T) {
	for i := 0; i < 16; i++ {
		cache, dir := t.TempDir(), t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, mihomoCacheDBFile), []byte("new DB"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := reconcileSelectedCache(cache, "old"); err != nil {
			t.Fatal(err)
		}
		e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
			if i%2 == 1 && r.Method == http.MethodPut {
				return nil, context.DeadlineExceeded
			}
			return healthResponse("{}")
		})
		e.dir = filepath.Join(cache, "missing")
		s.profile, s.cacheDir, s.dir, s.cacheOwner, s.isSubscription = "test", cache, dir, "old", true
		if err := e.SelectProxy(t.Context(), "G", fmt.Sprint(i)); err == nil {
			t.Fatal("save not rejected")
		}
		s.persistSelectedCache()
		if _, err := os.Stat(filepath.Join(cache, mihomoCacheDBFile)); !os.IsNotExist(err) {
			t.Fatal("uncommitted selection persisted under old owner")
		}
	}
}

func TestPropertyExitCONNECTBindsInstance(t *testing.T) {
	const id = "11111111-1111-1111-1111-111111111111"
	var calls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect && r.Header.Get("X-YG-Probe") == id {
			calls.Add(1)
		}
		w.WriteHeader(403)
	}))
	defer proxy.Close()
	e, s := healthEngine(t, func(*http.Request) (*http.Response, error) {
		return healthResponse(`{"now":"A","stamp":"first","pin":"` + id + `","delay":5}`)
	})
	s.primary = "main"
	s.routeRoot = "main"
	s.probe = proxy.Listener.Addr().(*net.TCPAddr).Port
	s.probeClientOnce = sync.Once{}
	s.probeClient.Store(nil)
	ctx, cancel := context.WithTimeout(e.active.ctx, 2*time.Second)
	defer cancel()
	r := probePath(ctx, s)
	if r.ip != "" || calls.Load() != 2 {
		t.Errorf("instance-bearing CONNECT calls %d", calls.Load())
	}
}
