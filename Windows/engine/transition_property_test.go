package engine

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestPropertySelectionVetoesProof(t *testing.T) {
	for _, fail := range []bool{false, true} {
		entered, release := make(chan struct{}), make(chan struct{})
		probe, finish := context.WithCancel(context.Background())
		var changing bool
		e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
			switch {
			case r.Method == http.MethodPut:
				close(entered)
				<-release
				if fail {
					return nil, errors.New("answer lost")
				}
				return healthResponse("{}")
			case r.URL.Host == "controller.invalid":
				return healthResponse("{}")
			}
			if changing {
				<-probe.Done()
				return healthResponse("ip=8.8.4.4")
			}
			return healthResponse("ip=1.1.1.1")
		})
		waitHealth(t, e.requestProbe(s, probeRegular))
		if !e.Status().ExitVerified {
			t.Fatal("control")
		}
		changing = true
		done := make(chan error, 1)
		go func() { done <- e.SelectProxy(s.ctx, "route", "B") }()
		<-entered
		during := e.Status()
		close(release)
		err := <-done
		after := e.Status()
		finish()
		if (err != nil) != fail || during.ExitVerified || after.ExitVerified || during.ExitIP != "" || after.ExitIP != "" {
			t.Errorf("retained stale evidence during=%v after=%v err=%v", during.ExitVerified, after.ExitVerified, err)
		}
		e.mu.RLock()
		pending := s.probeDone
		e.mu.RUnlock()
		if pending != nil {
			waitHealth(t, pending)
		}
		if e.Status().ExitIP != "8.8.4.4" {
			t.Error("no fresh proof after uncertain reply")
		}
	}
}

func TestPropertySeparateFailureEvidence(t *testing.T) {
	for _, prior := range []string{"", "cache_unconfirmed", "controller_unavailable"} {
		for _, next := range []string{"", "cache_unconfirmed", "controller_unavailable"} {
			for mode := 0; mode < 3; mode++ {
				var st Status
				s := &session{}
				now := time.Unix(1700000000, 0)
				probe := pathResult{checked: now, reason: prior, route: []string{"A"}, latency: -1}
				for i := 0; i < 2; i++ {
					st.recordProbe(s, probe)
					probe.checked = probe.checked.Add(30 * time.Second)
				}
				if mode == 1 {
					probe.route = []string{"B"}
				}
				if mode == 2 {
					probe.relay = new(relayAttemptStdin)
				}
				probe.reason = next
				st.recordProbe(s, probe)
				want := mode == 0 && (prior == "") == (next == "")
				if (st.Health == HealthUnreachable) != want {
					t.Errorf("before %q after %q mode %d: %s", prior, next, mode, st.Health)
				}
			}
		}
	}
}
