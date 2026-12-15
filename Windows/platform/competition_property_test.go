package platform

import (
	"errors"
	"testing"
)

type racingStore struct {
	*persistentProxy
	policy [32]byte
	// Simulate reading B after a successful write, followed by a third party restoring A.
	swap       bool
	sawForeign bool
}

func (s *racingStore) snapshotPolicy() (proxyState, [32]byte, error) {
	v, e := s.snapshot()
	return v, s.policy, e
}
func (s *racingStore) snapshot() (proxyState, error) {
	v, e := s.idStore.snapshot()
	if s.swap && s.writes > 0 && s.sawForeign {
		s.live = proxyState{3, sessionEP}
	}
	return v, e
}
func raceFixture() *racingStore {
	return &racingStore{persistentProxy: &persistentProxy{idStore: &idStore{pids: map[string]uint32{sessionEP: 10, priorEP: 20}, start: map[string]uint64{sessionEP: 101, priorEP: 201}}}}
}

func TestPropertyPolicyChangesDuringChildLookup(t *testing.T) {
	mockProxyIO(t)
	for i := 1; i <= 32; i++ {
		s := raceFixture()
		s.live = proxyState{3, priorEP}
		s.onListener = func(ep string) {
			if ep == sessionEP && s.saved != nil && s.writes == 0 {
				s.policy[i%32] = byte(i)
			}
		}
		l := ProxyLease{owner: "one"}
		err := l.change(s, sessionEP, true)
		if !errors.Is(err, ErrProxyYielded) || s.writes != 0 || s.saved != nil || s.live.Server != priorEP {
			t.Fatalf("policy transition %d: %v, wrote %d", i, err, s.writes)
		}
	}
}

func TestPropertyObservedHandoffIsFinal(t *testing.T) {
	mockProxyIO(t)
	for mask := 0; mask < 8; mask++ {
		s := raceFixture()
		s.live = proxyState{3, priorEP}
		s.swap = mask&1 != 0
		external := proxyState{3, "other.invalid:8888"}
		if mask&2 != 0 {
			external = proxyState{1, sessionEP}
		}
		take := func() {
			if s.writes == 1 && !s.sawForeign {
				s.live = external
				s.sawForeign = true
			}
		}
		s.onListener = func(ep string) {
			if mask&4 == 0 && ep == sessionEP {
				take()
			}
		}
		s.onRead = func() {
			if mask&4 != 0 {
				take()
			}
		}
		l := ProxyLease{owner: "one"}
		err := l.change(s, sessionEP, true)
		if !errors.Is(err, ErrProxyYielded) || !s.blocked || s.writes != 1 || s.saved == nil || !s.saved.Withdrawn || !l.yielded {
			t.Errorf("handoff %d: writes=%d blocked=%v err=%v", mask, s.writes, s.blocked, err)
		}
	}
}

func TestPropertyOptOutDuringRelease(t *testing.T) {
	mockProxyIO(t)
	for skip := 0; skip < 4; skip++ {
		l, st := proxyWithIDs(t, priorEP)
		s := &persistentProxy{idStore: st}
		reads := 0
		s.onRead = func() {
			if reads == skip {
				s.live = proxyState{1, sessionEP}
			}
			reads++
		}
		if err := l.change(s, "", false); err != nil || !s.blocked || s.saved != nil || s.writes != 0 {
			t.Errorf("read %d: blocked=%v writes=%d err=%v", skip, s.blocked, s.writes, err)
		}
	}
}

func TestPropertyListenerCheckCannotCertifyStaleSettings(t *testing.T) {
	mockProxyIO(t)
	for _, guard := range []bool{false, true} {
		for hit := 1; hit <= 2; hit++ {
			for _, external := range []proxyState{{3, priorEP}, {1, sessionEP}} {
				l, s := proxyWithIDs(t, priorEP)
				l.owner, s.saved.Owner = "test", "test"
				checks := 0
				s.onListener = func(ep string) {
					if ep == sessionEP {
						checks++
						if checks == hit {
							s.live = external
						}
					}
				}
				var err error
				if guard {
					g := proxyGuard{owner: "test"}
					err = g.recover(s, sessionEP, func(string) (guardProcess, error) {
						return guardProcess{done: make(chan struct{}), abort: func() {}}, nil
					})
					if g.channel() != nil {
						t.Errorf("stale watchdog installed at lookup %d", hit)
					}
				} else {
					err = l.change(s, sessionEP, false)
					if s.saved != nil || !l.yielded {
						t.Errorf("stale receipt at lookup %d", hit)
					}
				}
				if !errors.Is(err, ErrProxyYielded) || s.writes != 0 || s.live != external {
					t.Errorf("guard=%v hit=%d replacement=%v err=%v writes=%d", guard, hit, external, err, s.writes)
				}
			}
		}
	}
}
