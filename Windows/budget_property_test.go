package main

import (
	"errors"
	"testing"
	"time"
	"ygvpn/windows/engine"
)

// Model the retry window as a log, independently of the three-slot implementation.
func TestPropertyBudgetAcrossPaths(t *testing.T) {
	for seed := 0; seed < 32; seed++ {
		var m recoveryMonitor
		var log []time.Time
		now := time.Unix(1700000000, 0)
		for step := 0; step < 96; step++ {
			id := string(rune('A' + (step+seed)%5))
			now = now.Add(time.Duration(5+(step*seed)%33) * time.Second)
			for len(log) > 0 && now.Sub(log[0]) >= 5*time.Minute {
				log = log[1:]
			}
			if step%5 == 1 {
				m.plan.due(now, engine.Status{}, "", false)
			}
			st := engine.Status{Running: true, TUN: true, TUNUplink: 1, StartedAt: now.Add(-time.Minute), ExitVerified: true, Health: engine.HealthHealthy}
			var allowed bool
			switch (step + seed) % 3 {
			case 0:
				m.plan.due(now, st, id, true)
				st.ExitVerified = false
				st.Health = engine.HealthUnreachable
				allowed = m.plan.due(now, st, id, true)
			case 1:
				m.lost = lostUplink{session: st.StartedAt, confirmed: true}
				allowed = m.canRebind(now, st, id, true)
			case 2:
				m.plan.due(now.Add(-5*time.Second), engine.Status{}, id, true)
				allowed = m.plan.due(now, engine.Status{}, id, true)
			}
			if allowed != (len(log) < 3) {
				t.Fatalf("seed %d step %d: restarted=%v, last five minutes=%d", seed, step, allowed, len(log))
			}
			if allowed {
				log = append(log, now)
			}
		}
	}
}

func TestPropertyWakeRequiresFreshUplinkSamples(t *testing.T) {
	for _, sleep := range []time.Duration{time.Second, 4 * time.Second, time.Hour} {
		d := desktop{engine: &engine.Engine{}, networkChanged: make(chan struct{}, 1)}
		a := d.trayActions(func() {}, func() error { return nil })
		st := engine.Status{StartedAt: time.Unix(500, 0), Running: true, TUN: true, TUNUplink: 10}
		m := recoveryMonitor{}
		m.observeUplink(st.StartedAt, st, true, true)
		a.Suspend()
		a.Resume()
		if len(d.networkChanged) != 1 {
			t.Fatal("missed coalescing control")
		}
		m.network(&d, st.StartedAt.Add(sleep), true, func() (bool, bool, error) { return false, false, errors.New("simulated route error") })
		m.observeUplink(st.StartedAt.Add(sleep), st, true, false)
		if m.lost.confirmed {
			t.Fatal("sleep counted as a second stable observation", sleep)
		}
	}
}
