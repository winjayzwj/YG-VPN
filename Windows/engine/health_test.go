package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type healthTransport func(*http.Request) (*http.Response, error)

func (f healthTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func healthResponse(body string) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func healthEngine(t *testing.T, transport healthTransport) (*Engine, *session) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client := &http.Client{Transport: healthTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "controller.invalid" && r.URL.Path == "/proxies/fixture" {
			return healthResponse(`{"stamp":"fixture","pin":"` + probeA + `"}`)
		}
		return transport(r)
	})}
	s := &session{ctx: ctx, cancel: cancel, probe: 1, routeRoot: "fixture", control: controller{base: "http://controller.invalid", client: client}}
	s.probeClientOnce.Do(func() { s.probeClient.Store(client) })
	return &Engine{active: s, status: Status{Phase: "connected", Running: true, Health: HealthChecking}}, s
}

func TestHealthProbeEvidenceAndStop(t *testing.T) {
	var trace, fallback, delay string
	e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "controller.invalid":
			if r.URL.Path == "/connections" {
				return healthResponse("{}")
			}
			return healthResponse(delay)
		case "www.cloudflare.com":
			return healthResponse(trace)
		case "api.ipify.org":
			return healthResponse(fallback)
		}
		return nil, errors.New("unexpected probe destination")
	})
	s.primary = "test"
	mux := http.NewServeMux()
	e.Register(mux)
	for _, tc := range []struct {
		trace, fallback, delay, health, ip string
		ms                                 int
	}{
		{"ip=1.1.1.1\n", "", `{"delay":23}`, "healthy", "1.1.1.1", 23},
		{"ip=127.0.0.1", "10.0.0.1", `{"delay":9}`, "degraded", "", 9},
		{"portal\n1.1.1.1", "denied", "malformed", "degraded", "", -1},
		{"ip=1.1.1.1\n" + strings.Repeat("x", 4097), "2606:4700:4700::1111\n", "malformed", "healthy", "2606:4700:4700::1111", -1},
	} {
		trace, fallback, delay = tc.trace, tc.fallback, tc.delay
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/engine/probe", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		mux.ServeHTTP(rr, req)
		st := e.Status()
		if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"health":"`+tc.health+`"`) || !st.Running || st.Phase != "connected" || st.Health != tc.health || st.ExitIP != tc.ip || st.LatencyMS != tc.ms {
			t.Fatalf("unexpected probe result: %d %s", rr.Code, rr.Body.String())
		}
	}
	if err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	e.NetworkChanged()
	if st := e.Status(); st.Running || st.Health != "" || st.ExitIP != "" || st.LatencyMS != 0 {
		t.Fatalf("stale stopped status: %+v", st)
	}
}

func TestHealthSustainedFailureWindow(t *testing.T) {
	var s session
	start := time.Unix(100, 0)
	for _, tc := range []struct {
		second, latency int
		want            string
	}{
		{0, -1, "degraded"}, {1, -1, "degraded"}, {2, -1, "degraded"},
		{45, -1, "unreachable"}, {46, 7, "degraded"},
		{60, -1, "degraded"}, {120, -1, "degraded"}, {150, -1, "unreachable"},
	} {
		if got := s.pathHealth(tc.latency, "", start.Add(time.Duration(tc.second)*time.Second)); got != tc.want {
			t.Fatalf("t=%d: got %s, want %s", tc.second, got, tc.want)
		}
	}
}

func waitHealth(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("probe stalled")
	}
}

func TestHealthNetworkBurstDiscardsLateResponse(t *testing.T) {
	first, second := make(chan struct{}), make(chan struct{})
	late, release := context.WithCancel(context.Background())
	defer release()
	again, finish := context.WithCancel(context.Background())
	defer finish()
	var calls, active atomic.Int32
	e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
		if active.Add(1) != 1 {
			t.Error("overlapping probes")
		}
		defer active.Add(-1)
		switch calls.Add(1) {
		case 1:
			close(first)
			<-late.Done()
			if r.Context().Err() != nil {
				t.Error("network hints canceled the in-flight probe")
			}
			return healthResponse("ip=1.1.1.1")
		case 2:
			close(second)
			<-again.Done()
		}
		return healthResponse("ip=8.8.8.8")
	})
	e.status.Health, e.status.ExitIP, e.status.LatencyMS = HealthHealthy, "9.9.9.9", 42
	old := e.requestProbe(s, probeRegular)
	waitHealth(t, first)
	for range 8 {
		e.requestProbe(s, probeRegular)
	}
	if calls.Load() != 1 {
		t.Fatal("overlapping requests were not coalesced")
	}
	for range 8 {
		e.SetNetworkPath("B")
	}
	if st := e.Status(); !st.Running || st.Health != "checking" || st.ExitIP != "" || st.LatencyMS != 0 {
		t.Fatalf("old path survived a network change: %+v", st)
	}
	joined := e.requestProbe(s, probeRegular)
	release()
	waitHealth(t, second)
	if st := e.Status(); st.ExitIP != "" || st.Health == HealthHealthy {
		t.Error("late result was published before the recheck")
	}
	for range 32 {
		e.SetNetworkPath("B")
	}
	finish()
	waitHealth(t, old)
	waitHealth(t, joined)
	e.SetNetworkPath("B") // A duplicate after completion must not invalidate the proof either.
	if st := e.Status(); calls.Load() != 2 || st.ExitIP != "8.8.8.8" || st.Health != "healthy" {
		t.Fatalf("calls=%d, status=%+v", calls.Load(), st)
	}
}

func TestHealthFollowupPathChange(t *testing.T) {
	first, second := make(chan struct{}), make(chan struct{})
	one, releaseOne := context.WithCancel(context.Background())
	defer releaseOne()
	two, releaseTwo := context.WithCancel(context.Background())
	defer releaseTwo()
	var exits, delays atomic.Int32
	var e *Engine
	e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "controller.invalid" {
			if delays.Add(1) == 3 {
				return healthResponse(`{"delay":31}`)
			}
			return healthResponse(`{"delay":11}`)
		}
		switch exits.Add(1) {
		case 1:
			close(first)
			<-one.Done()
			return healthResponse("ip=1.1.1.1")
		case 2:
			close(second)
			<-two.Done()
			return healthResponse("ip=8.8.8.8")
		default:
			if st := e.Status(); st.Health == HealthHealthy || st.ExitIP != "" || st.LatencyMS != 0 {
				t.Error("old path was published while checking the new path")
			}
			return nil, errors.New("exit blocked on C")
		}
	})
	s.primary = "test"
	done := e.requestProbe(s, probeRegular)
	waitHealth(t, first)
	e.SetNetworkPath("B")
	releaseOne()
	waitHealth(t, second)
	for range 20 {
		e.SetNetworkPath("C")
	}
	releaseTwo()
	waitHealth(t, done)
	st := e.Status()
	if exits.Load() != 4 || delays.Load() != 3 || st.Health != HealthDegraded || st.ExitIP != "" || st.LatencyMS != 31 || !st.LastVerifiedAt.IsZero() {
		t.Fatalf("mixed A/B/C evidence: health=%s latency=%d exit attempts=%d delays=%d", st.Health, st.LatencyMS, exits.Load(), delays.Load())
	}
}

func TestHealthFailureWindowSurvivesHints(t *testing.T) {
	var requests atomic.Int32
	e, s := healthEngine(t, func(*http.Request) (*http.Response, error) {
		requests.Add(1)
		return nil, errors.New("offline")
	})
	start := time.Now().Add(-time.Minute)
	s.pathHealth(-1, "", start)
	s.pathHealth(-1, "", start.Add(30*time.Second))
	for range 16 {
		e.NetworkChanged()
	}
	waitHealth(t, e.requestProbe(s, probeRegular))
	if st := e.Status(); st.Health != HealthUnreachable || !s.firstFailure.Equal(start) {
		t.Errorf("notification reset failure window: health=%s failures=%d", st.Health, s.failedProbes)
	}
	for range 8 {
		if done := e.requestProbe(s, probeRegular); done != nil {
			waitHealth(t, done)
		}
	}
	if requests.Load() != 2 {
		t.Fatalf("cooldown bypassed: %d requests", requests.Load())
	}
}

func TestHealthOfflineAndResume(t *testing.T) {
	first := make(chan struct{})
	var calls atomic.Int32
	e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/connections" {
			return healthResponse("{}")
		}
		if calls.Add(1) == 1 {
			close(first)
			select {
			case <-r.Context().Done():
			case <-time.After(time.Second):
				t.Error("suspend did not cancel the probe")
			}
			return healthResponse("ip=1.1.1.1")
		}
		return healthResponse("ip=8.8.8.8")
	})
	old := e.requestProbe(s, probeRegular)
	waitHealth(t, first)
	e.SetNetworkAvailable(false)
	waitHealth(t, old)
	for range 6 {
		e.SetNetworkAvailable(false)
		e.NetworkChanged()
		e.requestProbe(s, probeSelection)
	}
	if done := e.requestProbe(s, probeRegular); done != nil {
		waitHealth(t, done)
	}
	if st := e.Status(); !st.Running || st.Phase != "connected" || st.Health == HealthHealthy || st.ExitIP != "" || st.Evidence.NetworkAvailable || calls.Load() != 1 {
		t.Errorf("offline probing or stale evidence: health=%s calls=%d", st.Health, calls.Load())
	}
	for range 6 {
		e.SetNetworkAvailable(true)
	}
	e.mu.RLock()
	resumed := s.probeDone
	e.mu.RUnlock()
	if resumed != nil {
		waitHealth(t, resumed)
	}
	if st := e.Status(); calls.Load() != 2 || st.ExitIP != "8.8.8.8" || st.Health != HealthHealthy {
		t.Errorf("missing or repeated resume: health=%s calls=%d", st.Health, calls.Load())
	}
	if err := e.Stop(); err != nil {
		t.Fatal(err)
	}
	e.SetNetworkAvailable(false)
	e.SetNetworkAvailable(true)
	if st := e.Status(); st.Running || e.active != nil || st.ExitVerified || !st.LastVerifiedAt.IsZero() {
		t.Fatal("availability overrode manual stop")
	}
}

func TestHealthSessionHandoff(t *testing.T) {
	first, second := make(chan struct{}), make(chan struct{})
	late, release := context.WithCancel(context.Background())
	defer release()
	e, old := healthEngine(t, func(*http.Request) (*http.Response, error) {
		close(first)
		<-late.Done()
		return healthResponse("ip=1.1.1.1")
	})
	_, next := healthEngine(t, func(*http.Request) (*http.Response, error) {
		close(second)
		return healthResponse("ip=8.8.8.8")
	})
	draining := e.requestProbe(old, probeRegular)
	waitHealth(t, first)
	old.cancel()
	e.mu.Lock()
	e.active = next
	e.mu.Unlock()
	done := e.requestProbe(next, probeRegular)
	select {
	case <-second:
		t.Error("new session raced the draining round")
	case <-time.After(50 * time.Millisecond):
	}
	release()
	waitHealth(t, draining)
	waitHealth(t, done)
	if st := e.Status(); st.ExitIP != "8.8.8.8" || st.Health != HealthHealthy {
		t.Error("previous session overwrote the new exit")
	}
}

func TestHealthSelectionDuringProbe(t *testing.T) {
	testLateProbe(t, func(e *Engine, s *session, done <-chan struct{}) {
		for range 9 {
			if e.requestProbe(s, probeSelection) != done {
				t.Fatal("selection spawned a parallel worker")
			}
		}
	})
}

func TestHealthRapidResume(t *testing.T) {
	testLateProbe(t, func(e *Engine, _ *session, _ <-chan struct{}) {
		e.SetNetworkAvailable(false)
		e.SetNetworkAvailable(true)
	})
}

func testLateProbe(t *testing.T, change func(*Engine, *session, <-chan struct{})) {
	t.Helper()
	first := make(chan struct{})
	late, release := context.WithCancel(context.Background())
	defer release()
	var calls atomic.Int32
	e, s := healthEngine(t, func(*http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			close(first)
			<-late.Done()
			return healthResponse("ip=1.1.1.1")
		}
		return healthResponse("ip=8.8.8.8")
	})
	done := e.requestProbe(s, probeRegular)
	waitHealth(t, first)
	change(e, s, done)
	release()
	waitHealth(t, done)
	if st := e.Status(); st.ExitIP != "8.8.8.8" || calls.Load() != 2 {
		t.Errorf("stale evidence or multiple rechecks: calls=%d", calls.Load())
	}
}

func TestHealthBlockedExitStillMeasuresDelay(t *testing.T) {
	measured := make(chan struct{})
	var requests atomic.Int32
	e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		if r.URL.Host == "controller.invalid" {
			close(measured)
			return healthResponse(`{"delay":8}`)
		}
		select {
		case <-measured:
		case <-time.After(300 * time.Millisecond):
			t.Error("blocked exit prevented an independent delay sample")
		}
		return nil, context.DeadlineExceeded
	})
	s.primary = "test"
	s.pathHealth(-1, "", time.Now().Add(-time.Minute))
	s.pathHealth(-1, "", time.Now().Add(-30*time.Second))
	waitHealth(t, e.requestProbe(s, probeRegular))
	if st := e.Status(); requests.Load() != 3 || st.Health != HealthDegraded || st.LatencyMS != 8 || st.ExitIP != "" {
		t.Fatal("delay-only path misclassified or extra request issued")
	}
}

func TestHealthHistoricalAndExpiredEvidence(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name           string
		start, checked time.Time
	}{
		{"missing", now, time.Time{}},
		{"expired", now.Add(-time.Hour), now.Add(-time.Minute)},
		{"future", now, now.Add(time.Minute)},
		{"previous session", now, now.Add(-time.Second)},
	} {
		e, _ := healthEngine(t, nil)
		e.status.Health, e.status.ExitIP, e.status.LatencyMS = HealthHealthy, "1.1.1.1", 12
		e.status.StartedAt = tc.start
		e.status.LastVerifiedAt = tc.checked
		e.status.Evidence = ProbeEvidence{CheckedAt: tc.checked, Exit: "verified", NetworkAvailable: true}
		if st := e.Status(); !st.Running || st.Health == HealthHealthy || st.ExitVerified || st.ExitIP != "" || st.LatencyMS != 0 {
			t.Errorf("invalid historical evidence accepted: %s", tc.name)
		}
	}
}

func TestHealthCachedExit(t *testing.T) {
	e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
		value := "ip=1.1.1.1"
		if r.URL.Host == "api.ipify.org" {
			value = "8.8.8.8"
		}
		resp, _ := healthResponse(value)
		resp.Header = http.Header{"Age": {"600"}}
		return resp, nil
	})
	waitHealth(t, e.requestProbe(s, probeRegular))
	if st := e.Status(); st.Health == HealthHealthy || st.ExitIP != "" {
		t.Fatal("cached IP response credited as a fresh exit")
	}
}

func TestHealthEvidenceAndDiagnostics(t *testing.T) {
	var fail bool
	e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "controller.invalid" {
			return healthResponse(`{"delay":9}`)
		}
		if fail {
			return nil, errors.New("sensitive transport message")
		}
		return healthResponse("ip=1.1.1.1")
	})
	s.primary = "test"
	e.assets = t.TempDir()
	mux := http.NewServeMux()
	e.Register(mux)
	var last time.Time
	for _, want := range []string{"verified", "failed"} {
		fail = want == "failed"
		waitHealth(t, e.requestProbe(s, probeRegular))
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest("GET", "/api/engine/diagnostics", nil))
		var body struct {
			Status Status
			Report string
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		st := body.Status
		if !st.Running || st.ExitVerified != !fail || st.LastVerifiedAt.IsZero() || (!last.IsZero() && !last.Equal(st.LastVerifiedAt)) {
			t.Errorf("%s: missing or stale verification state", want)
		}
		last = st.LastVerifiedAt
		if fail && (st.ExitIP != "" || st.Health == HealthHealthy) {
			t.Fatal("delay inherited a previous exit")
		}
		ev := st.Evidence
		if !ev.NetworkAvailable || ev.Latency != "verified" || ev.Exit != want || ev.DNS != "unknown" || ev.Reason == "" {
			t.Errorf("%s: incomplete layered evidence", want)
		}
		label := "出口验证 通过"
		if fail {
			label = "出口验证 未通过（仅延迟可用）"
		}
		if !strings.Contains(body.Report, label) || !strings.Contains(body.Report, "DNS 验证未知") || strings.Contains(body.Report, "1.1.1.1") || strings.Contains(rr.Body.String(), "sensitive transport") {
			t.Errorf("%s: missing or unredacted diagnostics", want)
		}
	}
}

type silentTraffic struct {
	context.Context
	t *testing.T
}

func (s silentTraffic) Read([]byte) (int, error) {
	select {
	case <-s.Done():
		return 0, s.Err()
	case <-time.After(3 * time.Second):
		s.t.Fatal("stalled stream was not canceled")
		return 0, io.EOF
	}
}

func TestHealthTrafficSilencePreservesCounters(t *testing.T) {
	var stream int
	e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
		stream++
		if stream == 1 {
			body := io.MultiReader(strings.NewReader(`{"downTotal":12,"upTotal":3}`), silentTraffic{r.Context(), t})
			return &http.Response{StatusCode: 200, Body: io.NopCloser(body)}, nil
		}
		return healthResponse(`{"downTotal":19,"upTotal":5}`)
	})
	s.lastSample = time.Now().Add(-time.Second)
	var rx, tx int64
	e.SetStatsCallback(func(_ string, down, up int64) { rx += down; tx += up })
	for range 2 {
		if !e.readTraffic(s, 50*time.Millisecond) {
			t.Fatal("missing traffic frame")
		}
	}
	if rx != 19 || tx != 5 {
		t.Fatalf("replayed or missing bytes after stream recovery: %d/%d", rx, tx)
	}
}

func TestHealthPathChangedDuringCooldown(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	e, s := healthEngine(t, func(req *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
			return healthResponse("ip=1.1.1.1")
		}
		return healthResponse("ip=8.8.8.8")
	})
	done := e.requestProbe(s, probeRegular)
	waitHealth(t, started)
	e.mu.Lock()
	s.probeAfter = time.Now().Add(50 * time.Millisecond)
	e.mu.Unlock()
	e.SetNetworkPath("new")
	close(release)
	waitHealth(t, done)
	if st := e.Status(); st.ExitIP != "8.8.8.8" || !st.ExitVerified {
		t.Fatalf("outdated result: %+v", st)
	}
}

func TestHealthOfflineTimeDoesNotCountAsFailure(t *testing.T) {
	e, s := healthEngine(t, func(*http.Request) (*http.Response, error) { return nil, errors.New("not ready") })
	now := time.Now()
	s.pathHealth(-1, "", now.Add(-time.Minute))
	s.pathHealth(-1, "", now.Add(-40*time.Second))
	e.SetNetworkAvailable(false)
	e.SetNetworkAvailable(true)
	e.mu.RLock()
	done := s.probeDone
	e.mu.RUnlock()
	waitHealth(t, done)
	if st := e.Status(); st.Health != HealthDegraded || s.failedProbes != 1 {
		t.Fatalf("offline time triggered repair with %d failures", s.failedProbes)
	}
}
