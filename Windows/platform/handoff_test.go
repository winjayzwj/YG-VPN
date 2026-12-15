package platform

import (
	"errors"
	"testing"
)

func TestPriorLookupCannotAuthorizeNewChild(t *testing.T) {
	mockProxyIO(t)
	s := &idStore{pids: map[string]uint32{sessionEP: 10, priorEP: 20}, start: map[string]uint64{sessionEP: 101, priorEP: 201}}
	s.live = proxyState{3, priorEP}
	s.onListener = func(ep string) {
		if s.saved != nil && ep == priorEP {
			s.start[sessionEP] = 202
		}
	}
	var l ProxyLease
	if err := l.change(s, sessionEP, true); err == nil || s.writes != 0 || s.live.Server != priorEP || s.saved != nil {
		t.Fatal("foreign listener published")
	}
}

func TestLastReadCannotRestoreOverNewOwner(t *testing.T) {
	mockProxyIO(t)
	l, s := proxyWithIDs(t, priorEP)
	reads := 0
	s.onRead = func() {
		reads++
		if reads == 3 {
			s.start[sessionEP]++
		}
	}
	if err := l.change(s, "", false); err != nil || s.writes != 0 || !l.yielded || s.live.Server != sessionEP {
		t.Fatal("foreign listener overwritten")
	}
}

type changingPolicy struct{ *idStore }

func (s changingPolicy) snapshotPolicy() (proxyState, [32]byte, error) {
	if s.writes > 0 {
		s.live = proxyState{3, "other.invalid:81"}
	}
	v, e := s.snapshot()
	return v, [32]byte{}, e
}
func TestFinalPolicyReadCannotCertifyForeignState(t *testing.T) {
	mockProxyIO(t)
	s := changingPolicy{&idStore{pids: map[string]uint32{sessionEP: 10}, start: map[string]uint64{sessionEP: 101}}}
	s.live = proxyState{1, ""}
	var l ProxyLease
	if err := l.change(s, sessionEP, true); err == nil || s.live.Server != "other.invalid:81" || s.saved != nil || s.writes != 1 {
		t.Fatal("certified a foreign state")
	}
}
func TestRelinquishDuringReceiptPreservesLocalMode(t *testing.T) {
	mockProxyIO(t)
	s := &idStore{pids: map[string]uint32{sessionEP: 10}, start: map[string]uint64{sessionEP: 101}}
	s.live = proxyState{1, ""}
	s.onRead = func() {
		if s.saved != nil {
			s.live = proxyState{3, "new.invalid:88"}
		}
	}
	var l ProxyLease
	if err := l.change(s, sessionEP, true); !errors.Is(err, ErrProxyYielded) || s.saved != nil || s.writes != 0 {
		t.Fatalf("expected clean handoff, got %v", err)
	}
}

type persistentProxy struct {
	*idStore
	blocked bool
}

func (s *persistentProxy) autoBlocked() (bool, error) { return s.blocked, nil }
func (s *persistentProxy) blockAuto(v bool) error     { s.blocked = v; return nil }

func TestOptOutSurvivesWatchdogAndStartup(t *testing.T) {
	mockProxyIO(t)
	for _, observed := range []bool{true, false} {
		l, st := proxyWithIDs(t, priorEP)
		l.owner = "watch"
		st.saved.Owner = l.owner
		s := &persistentProxy{idStore: st}
		s.live = proxyState{1, sessionEP}
		if observed {
			if err := l.relinquish(s, sessionEP); err != nil {
				t.Fatal(err)
			}
			s.live = proxyState{3, sessionEP}
		}
		guardLease := &ProxyLease{owner: "watch"}
		if err := guardLease.change(s, "", false); err != nil || !s.blocked || s.saved != nil || s.live.Flags != 1 || (s.writes == 1) != observed || s.writes > 1 {
			t.Fatal("watchdog must remove only its still-active endpoint")
		}
		s.writes = 0
		s.live = proxyState{1, ""}
		var newLease ProxyLease
		var g proxyGuard
		start := func(string) (guardProcess, error) { return guardProcess{done: make(chan struct{})}, nil }
		if !errors.Is(newLease.applyWatched(s, &g, start, sessionEP, nil, nil), ErrProxyYielded) || s.writes != 0 {
			t.Error("auto-start ignored opt-out")
		}
		if err := newLease.applyWatched(s, &g, start, sessionEP, captureProxyConsent(s), nil); err != nil || s.blocked || s.writes != 1 {
			t.Error("explicit consent failed", err)
		}
	}
}

func TestFailedRepairDoesNotLoseReceipt(t *testing.T) {
	mockProxyIO(t)
	l, s := proxyWithIDs(t, priorEP)
	s.onListener = func(ep string) {
		if ep == priorEP && s.writes > 0 {
			s.start[priorEP]++
			s.failSet = true
		}
	}
	if l.change(s, "", false) == nil || s.saved == nil {
		t.Fatal("correction unexpectedly succeeded")
	}
	s.onListener = nil
	if l.change(s, "", false) == nil || s.saved == nil {
		t.Fatal("lost unverified endpoint")
	}
	s.live = proxyState{3, "new.invalid:80"}
	if err := l.change(s, "", false); err != nil || s.saved != nil || s.live.Server != "new.invalid:80" {
		t.Fatal("lost later handoff", err)
	}
}
