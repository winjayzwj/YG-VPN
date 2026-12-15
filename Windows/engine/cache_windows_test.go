package engine

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// Once a live choice has no durable counterpart, a later save in another
// group must not give the whole session database a new owner.
func TestPropertySelectionCacheTransaction(t *testing.T) {
	for failures := 0; failures < 16; failures++ {
		shared, sessionDir := t.TempDir(), t.TempDir()
		if err := os.WriteFile(filepath.Join(sessionDir, mihomoCacheDBFile), []byte("live DB"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := reconcileSelectedCache(shared, "prior"); err != nil {
			t.Fatal(err)
		}
		e, s := healthEngine(t, func(*http.Request) (*http.Response, error) { return healthResponse("{}") })
		s.profile, s.primary, s.contentHash, s.cacheDir, s.dir, s.cacheOwner, s.isSubscription = "fixture", "Main", "input", shared, sessionDir, "prior", true
		for index, group := range []string{"A", "B", "C", "D"} {
			fail := failures&(1<<index) != 0
			e.dir = shared
			if fail {
				e.dir = filepath.Join(shared, "missing")
			}
			if err := e.SelectProxy(t.Context(), group, "node"); (err != nil) != fail {
				t.Fatalf("mask %d, save %s: %v", failures, group, err)
			}
		}
		s.persistSelectedCache()
		data, err := os.ReadFile(filepath.Join(shared, mihomoCacheDBFile))
		if failures == 0 {
			if err != nil || string(data) != "live DB" {
				t.Fatal("all-saved control", err)
			}
		} else if !os.IsNotExist(err) {
			t.Errorf("published an uncommitted choice, mask %04b", failures)
		}
	}
}
