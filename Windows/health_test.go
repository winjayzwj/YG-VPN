package main

import (
	"context"
	"testing"
	"time"

	"ygvpn/windows/account"
	"ygvpn/windows/engine"
)

func TestHealthRepairRequiresVerifiedOutage(t *testing.T) {
	var plan reconnectPlan
	now := time.Unix(1000, 0)
	for i, tc := range []struct {
		health, line    string
		enabled, repair bool
	}{
		{"unreachable", "a", true, false},
		{"healthy", "a", true, false},
		{"checking", "a", true, false},
		{"degraded", "a", true, false},
		{"unreachable", "a", true, true},
		{"unreachable", "a", true, false},
		{"checking", "a", true, false},
		{"unreachable", "a", true, false},
		{"healthy", "a", true, false},
		{"unreachable", "b", true, false},
		{"healthy", "b", true, false},
		{"unreachable", "b", false, false},
		{"unreachable", "b", true, false},
		{"healthy", "b", true, false},
		{"unreachable", "b", true, true},
	} {
		st := engine.Status{Running: true, StartedAt: time.Unix(900, 0), Health: tc.health, ExitVerified: tc.health == "healthy"}
		if got := plan.due(now, st, tc.line, tc.enabled); got != tc.repair {
			t.Fatalf("step %d: %+v, repair=%t", i, tc, got)
		}
		now = now.Add(time.Minute)
	}
	plan.due(now, engine.Status{Running: true, StartedAt: now, Health: "healthy", ExitVerified: true}, "b", true)
	if plan.due(now.Add(time.Minute), engine.Status{Running: true, StartedAt: now.Add(time.Second), Health: "unreachable"}, "b", true) {
		t.Fatal("inherited proof of connectivity from a previous session")
	}
}

func TestHealthCrashLoopBackoff(t *testing.T) {
	var plan reconnectPlan
	now := time.Unix(1000, 0)
	for _, seconds := range []int{5, 10, 20, 40, 60, 60} {
		// Separate the backoff ladder from the rolling five-minute cap tested below.
		now = now.Add(5 * time.Minute)
		// The process can report running and die before even one successful probe.
		if plan.due(now, engine.Status{Running: true, Health: "checking"}, "a", true) {
			t.Fatal("restarted while checking")
		}
		if plan.due(now, engine.Status{}, "a", true) {
			t.Fatal("restarted immediately after exit")
		}
		now = now.Add(time.Duration(seconds) * time.Second)
		if plan.due(now.Add(-time.Millisecond), engine.Status{}, "a", true) || !plan.due(now, engine.Status{}, "a", true) {
			t.Fatalf("expected a %d second wait", seconds)
		}
	}
	plan.due(now, engine.Status{Running: true, Health: "healthy", ExitVerified: true}, "a", true)
	if plan.due(now, engine.Status{}, "a", true) || !plan.due(now.Add(5*time.Second), engine.Status{}, "a", true) {
		t.Fatal("healthy path did not reset backoff")
	}
	plan.due(now, engine.Status{}, "a", true)
	if plan.due(now.Add(time.Hour), engine.Status{}, "a", false) || plan.due(now.Add(time.Hour), engine.Status{}, "", true) {
		t.Fatal("ignored disconnect or missing selection")
	}
}

func TestHealthNetworkEventRespectsDisconnect(t *testing.T) {
	d := &desktop{engine: &engine.Engine{}, lib: library{Selected: "a", AutoReconnect: true}, networkChanged: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.monitorConnection(ctx, false)
	}()
	for range 2 {
		select {
		case d.networkChanged <- struct{}{}:
		case <-time.After(2 * time.Second):
			t.Fatal("monitor is not consuming network notifications")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("monitor did not stop")
	}
	if d.wantConnection || d.engine.Status().Running {
		t.Fatal("a notification overrode a manual disconnect")
	}
}

func TestConnectionLabel(t *testing.T) {
	st := engine.Status{Running: true, Health: engine.HealthHealthy, ExitVerified: true, SystemProxy: true}
	check := func(want string, requested bool) {
		t.Helper()
		if got := connectionLabel(st, requested); got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	}
	check("已连接", true)
	st.SystemProxy = false
	check("代理已让出", true)
	check("仅本地代理", false)
	st.TUN = true
	check("已连接", false)
	st.Mode = "direct"
	check("直连模式", false)
	st.ExitVerified = false
	st.ExitIP = "8.8.8.8"
	st.LatencyMS = 32
	check("验证中", false)
	st.Health = engine.HealthDegraded
	check("网络波动", false)
	st.Health = engine.HealthUnreachable
	check("网络异常", false)
	st.Evidence.Reason = "network_unavailable"
	check("等待网络", false)
	st.Running = false
	check("未连接", false)
}

func TestRecoveryBudgetAndEvidence(t *testing.T) {
	now := time.Unix(5000, 0)
	var p reconnectPlan
	st := engine.Status{StartedAt: now, Running: true, Health: engine.HealthHealthy, LatencyMS: 25}
	p.due(now, st, "a", true)
	st.Health = engine.HealthUnreachable
	if p.due(now, st, "a", true) {
		t.Fatal("latency alone armed recovery")
	}
	for i := 0; i < 4; i++ {
		at := now.Add(time.Duration(i) * time.Minute)
		st.Health, st.ExitVerified = engine.HealthHealthy, true
		p.due(at, st, "a", true)
		st.Health, st.ExitVerified = engine.HealthUnreachable, false
		if got := p.due(at, st, "a", true); got != (i < 3) {
			t.Fatalf("attempt %d: %t", i+1, got)
		}
	}
	if !p.due(now.Add(5*time.Minute), st, "a", true) {
		t.Fatal("repair never resumed")
	}
}

func TestCrashBudget(t *testing.T) {
	var p reconnectPlan
	now := time.Unix(5000, 0)
	var attempts []int
	for i := 0; i <= 305; i++ {
		if p.due(now.Add(time.Duration(i)*time.Second), engine.Status{}, "a", true) {
			attempts = append(attempts, i)
		}
	}
	if len(attempts) != 4 || attempts[0] != 5 || attempts[3] != 305 {
		t.Fatalf("unexpected retry times: %v", attempts)
	}
}

func TestNetworkSleepPauseAndManualCancel(t *testing.T) {
	d := &desktop{engine: &engine.Engine{}, wantConnection: true, lib: library{Selected: "a", AutoReconnect: true}}
	m := recoveryMonitor{resume: true}
	now := time.Unix(500, 0)
	reads := 0
	online := func() (bool, bool, error) { reads++; return true, false, nil }
	d.suspended.Store(true)
	m.network(d, now, true, online)
	m.advance(d, now)
	if !m.offline || reads != 0 || !m.resume {
		t.Fatal("sleep triggered work")
	}
	d.suspended.Store(false)
	m.network(d, now, true, func() (bool, bool, error) { return false, false, nil })
	m.advance(d, now)
	if !m.offline || !m.resume {
		t.Fatal("missing route did not pause")
	}
	d.wantConnection = false
	m.network(d, now.Add(31*time.Second), false, online)
	m.advance(d, now)
	if m.resume || d.wantConnection || m.offline || reads != 1 {
		t.Fatal("resurrected disconnected session")
	}
}

func TestSwitchRequiresCurrentProof(t *testing.T) {
	now := time.Now()
	d := &desktop{fallbackID: "working", switchDeadline: now.Add(time.Second)}
	st := engine.Status{Running: true, Health: engine.HealthDegraded, LatencyMS: 12}
	if !d.checkSwitch(now, st) || d.fallbackID == "" {
		t.Fatal("latency discarded fallback")
	}
	st.Evidence.Reason = "expired"
	if !d.checkSwitch(now.Add(time.Minute), st) || d.fallbackID == "" {
		t.Fatal("expired evidence triggered rollback")
	}
	st.Health = engine.HealthHealthy
	st.ExitVerified = true
	if d.checkSwitch(now, st) || d.fallbackID != "" {
		t.Fatal("verified switch kept stale fallback")
	}
	d.fallbackID = "working"
	if d.checkSwitch(now, engine.Status{}) || d.fallbackID != "" {
		t.Fatal("unwanted restart")
	}
}

func TestOfflineDoesNotSpendSwitchWindow(t *testing.T) {
	now := time.Unix(5000, 0)
	d := &desktop{account: &account.Client{}, engine: &engine.Engine{}, wantConnection: true, lib: library{AutoReconnect: true, Selected: "new"}, fallbackID: "old", switchDeadline: now.Add(40 * time.Second)}
	m := recoveryMonitor{offline: true}
	m.advance(d, now)
	m.advance(d, now.Add(70*time.Second))
	m.offline = false
	resumed := now.Add(90 * time.Second)
	m.advance(d, resumed)
	if d.fallbackID != "old" || d.switchDeadline.Sub(resumed) != 40*time.Second {
		t.Fatalf("offline time consumed switch window: %v", d.switchDeadline.Sub(resumed))
	}
}

func TestRetryWhenRepairFailedBeforeStop(t *testing.T) {
	now := time.Unix(6000, 0)
	verified := engine.Status{Running: true, StartedAt: now, Health: engine.HealthHealthy, ExitVerified: true, LastVerifiedAt: now}
	st := verified
	st.Health = engine.HealthUnreachable
	st.ExitVerified = false
	var p reconnectPlan
	p.due(now, verified, "a", true)
	now = now.Add(time.Minute)
	if !p.due(now, st, "a", true) {
		t.Fatal("missing first repair")
	}
	p.failedStart(now, st)
	if p.due(now.Add(4*time.Second), st, "a", true) || !p.due(now.Add(5*time.Second), st, "a", true) {
		t.Fatal("missing bounded retry")
	}
	p.failedStart(now.Add(5*time.Second), st)
	if p.due(now.Add(10*time.Second), st, "a", true) || !p.due(now.Add(15*time.Second), st, "a", true) {
		t.Fatal("expected exponential backoff")
	}
	p.failedStart(now.Add(15*time.Second), st)
	if p.due(now.Add(time.Minute), st, "a", true) {
		t.Fatal("ignored budget")
	}
	if p.due(now.Add(5*time.Minute), st, "a", false) || p.due(now.Add(6*time.Minute), st, "a", true) {
		t.Fatal("restarted after manual cancellation")
	}
}
func TestUncertainRouteNeverRollsBackOnItsOwn(t *testing.T) {
	for _, reason := range []string{"direct_selection", "route_unknown", "route_changed"} {
		d := desktop{fallbackID: "old", lib: library{AutoReconnect: true}}
		d.checkSwitch(time.Now(), engine.Status{Running: true, Health: engine.HealthDegraded, Evidence: engine.ProbeEvidence{Reason: reason}})
		if (d.fallbackID != "") != (reason == "route_changed") {
			t.Fatal(reason)
		}
	}
}
func TestFallbackDetectsLostRouteNotification(t *testing.T) {
	d := &desktop{engine: &engine.Engine{}}
	var m recoveryMonitor
	now := time.Unix(500, 0)
	calls := 0
	sample := func() (bool, bool, error) {
		calls++
		switch calls {
		case 2:
			return false, false, context.DeadlineExceeded
		case 3:
			return true, true, nil
		default:
			return true, false, nil
		}
	}
	m.network(d, now, false, sample)
	m.network(d, now.Add(30*time.Second), false, sample)
	m.network(d, now.Add(33*time.Second), false, sample)
	if m.offline || m.path != 1 || calls != 3 {
		t.Fatal(calls, m.path)
	}
	m.network(d, now.Add(63*time.Second), false, sample)
	if m.path != 1 {
		t.Fatal("unchanged sample triggered probe")
	}
}

func TestRebindRequiresTwoSamplesAndSession(t *testing.T) {
	now := time.Unix(9900, 0)
	st := engine.Status{Running: true, TUN: true, TUNUplink: 13, StartedAt: now}
	var m recoveryMonitor
	m.observeUplink(now, st, true, true)
	if m.canRebind(now.Add(time.Minute), st, "a", true) {
		t.Fatal("rebound after a single sample")
	}
	m.observeUplink(now.Add(2*time.Second), st, true, false)
	if m.canRebind(now.Add(2*time.Second), st, "a", true) {
		t.Fatal("too early")
	}
	now = now.Add(4 * time.Second)
	m.observeUplink(now, st, true, false)
	if m.canRebind(now, st, "a", false) {
		t.Fatal("ignored disabled auto-reconnect")
	}
	other := st
	other.StartedAt = now
	if m.canRebind(now, other, "a", true) {
		t.Fatal("restarted user replacement")
	}
	if !m.canRebind(now, st, "a", true) || m.canRebind(now, st, "a", true) {
		t.Fatal("missing or duplicate recovery")
	}
	m.observeUplink(now, st, false, false)
	if m.canRebind(now.Add(time.Minute), st, "a", true) {
		t.Fatal("rebound after original link returned")
	}
	for i := 0; i < 3; i++ {
		now = now.Add(10 * time.Second)
		m.observeUplink(now, st, true, true)
		now = now.Add(4 * time.Second)
		m.observeUplink(now, st, true, false)
		if m.canRebind(now, st, "a", true) != (i < 2) {
			t.Fatal("rebind exceeded shared budget", i)
		}
	}
}
