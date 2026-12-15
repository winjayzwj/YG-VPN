package engine

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewSelectionHasIndependentFailureWindow(t *testing.T) {
	e, s := healthEngine(t, func(*http.Request) (*http.Response, error) { return healthResponse("invalid") })
	s.failedProbes = 2
	s.firstFailure = time.Now().Add(-time.Minute)
	waitHealth(t, e.requestProbe(s, probeSelection))
	if s.failedProbes != 1 || e.Status().Health == HealthUnreachable {
		t.Error("selection inherited its predecessor's failures")
	}
}
func TestAutomaticRouteHasIndependentFailureWindow(t *testing.T) {
	member := "A"
	e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/proxies/group" {
			return healthResponse(`{"pin":"` + probeA + `","stamp":"` + member + `"}`)
		}
		return healthResponse("invalid")
	})
	s.primary = "group"
	s.routeRoot = "group"
	for range 2 {
		waitHealth(t, e.requestProbe(s, probeRegular))
	}
	if s.failedProbes != 2 {
		t.Fatal("bad control")
	}
	s.firstFailure = time.Now().Add(-time.Minute)
	member = "B"
	waitHealth(t, e.requestProbe(s, probeRegular))
	if s.failedProbes != 1 || e.Status().Health == HealthUnreachable {
		t.Error("new automatic route inherited failures")
	}
}

func TestSSHBackoffCannotKeepOldExit(t *testing.T) {
	e, s := healthEngine(t, func(*http.Request) (*http.Response, error) { return healthResponse("ip=1.1.1.1") })
	var active atomic.Pointer[relayAttemptStdin]
	s.relaySlot = &active
	active.Store(new(relayAttemptStdin))
	waitHealth(t, e.requestProbe(s, probeRegular))
	if !e.Status().ExitVerified {
		t.Fatal("live control failed")
	}
	active.Store(nil)
	if e.Status().ExitVerified {
		t.Error("SSH exited")
	}
	active.Store(new(relayAttemptStdin))
	if e.Status().ExitVerified {
		t.Error("replacement inherited evidence")
	}
	e.checkRoute(s)
	e.mu.RLock()
	done := s.probeDone
	e.mu.RUnlock()
	if done != nil {
		waitHealth(t, done)
	}
	if !e.Status().ExitVerified {
		t.Error("fresh probe missing")
	}
}

func TestDynamicGroupRevokesDirectExit(t *testing.T) {
	var direct atomic.Bool
	e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/proxies/group" {
			if direct.Load() {
				return healthResponse(`{"reason":"direct_selection"}`)
			}
			return healthResponse(`{"stamp":"A","pin":"` + probeA + `"}`)
		}
		return healthResponse("ip=1.1.1.1")
	})
	s.primary = "group"
	s.routeRoot = "group"
	waitHealth(t, e.requestProbe(s, probeRegular))
	if !e.Status().ExitVerified {
		t.Fatal("initial control failed")
	}
	direct.Store(true)
	e.checkRoute(s)
	if e.Status().ExitVerified {
		t.Error("DIRECT kept the old verified exit")
	}
	e.mu.RLock()
	done := s.probeDone
	e.mu.RUnlock()
	if done != nil {
		waitHealth(t, done)
	}
	if e.Status().Evidence.Reason != "direct_selection" {
		t.Fatal(e.Status().Evidence)
	}
}
