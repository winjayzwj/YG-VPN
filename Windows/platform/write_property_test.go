package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

type journalStore struct {
	*persistentProxy
	hash      [32]byte
	observed  []proxyState
	pending   []byte
	beforeSet func()
	changed   bool
	afterSet  func()
	ignore    bool
}

func (s *journalStore) snapshotPolicy() (proxyState, [32]byte, error) {
	v, err := s.snapshot()
	return v, s.hash, err
}
func (s *journalStore) set(next proxyWrite) error {
	if s.beforeSet != nil {
		s.beforeSet()
	}
	if err := next.check(s, func() (bool, error) { return s.changed, nil }); err != nil {
		return err
	}
	s.observed = append(s.observed, next.to)
	s.pending, _ = json.Marshal(s.saved)
	if s.ignore {
		return nil
	}
	err := s.idStore.set(next)
	if s.afterSet != nil {
		s.afterSet()
	}
	return err
}

func journal() *journalStore {
	st := raceFixture().persistentProxy
	st.live = proxyState{11, priorEP}
	s := &journalStore{persistentProxy: st}
	s.hash[0] = 1
	return s
}

func reloadReceipt(t *testing.T, s *journalStore, record []byte) {
	t.Helper()
	s.saved = nil
	if err := json.Unmarshal(record, &s.saved); err != nil || s.saved == nil {
		t.Fatalf("missing recovery journal: %v", err)
	}
}

func TestPropertyNeverWriteReplacedPrior(t *testing.T) {
	mockProxyIO(t)
	for _, restart := range []bool{false, true} {
		for iteration := 1; iteration <= 8; iteration++ {
			s := journal()
			lease := &ProxyLease{owner: "test"}
			if err := lease.change(s, sessionEP, true); err != nil {
				t.Fatal(err)
			}
			if restart {
				raw, _ := json.Marshal(s.saved)
				reloadReceipt(t, s, raw)
				lease = &ProxyLease{}
			}
			calls := 0
			s.onListener = func(ep string) {
				if ep == sessionEP {
					calls++
					if calls == 2 {
						s.start[priorEP] += uint64(iteration)
					}
				}
			}
			s.observed = nil
			if err := lease.change(s, "", false); err != nil {
				t.Fatal(err)
			}
			if len(s.observed) != 1 || s.observed[0] != (proxyState{9, ""}) || !lease.yielded || !s.blocked {
				t.Errorf("restart=%v: unsafe intermediate sequence %+v", restart, s.observed)
			}
		}
	}
}

func TestPropertyRestorePolicyAtRestart(t *testing.T) {
	mockProxyIO(t)
	for i := range 32 {
		s := journal()
		if err := (&ProxyLease{owner: "test"}).change(s, sessionEP, true); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(s.saved)
		reloadReceipt(t, s, raw)
		s.hash[i] ^= 0x40
		s.observed = nil
		if err := (&ProxyLease{}).change(s, "", false); err != nil {
			t.Fatal(err)
		}
		if len(s.observed) != 1 || s.live != (proxyState{1, ""}) || !s.blocked {
			t.Errorf("policy byte %d: restored withdrawn settings %+v", i, s.observed)
		}
	}
}

func TestPropertyRecoveryAfterReturnWrite(t *testing.T) {
	mockProxyIO(t)
	for mode := 0; mode < 4; mode++ {
		s := journal()
		l := &ProxyLease{owner: "test"}
		if err := l.change(s, sessionEP, true); err != nil {
			t.Fatal(err)
		}
		if err := l.change(s, "", false); err != nil {
			t.Fatal(err)
		}
		reloadReceipt(t, s, s.pending)
		if mode&1 != 0 {
			s.start[priorEP]++
		}
		if mode&2 != 0 {
			s.live = proxyState{3, "external.invalid:321"}
		}
		s.observed = nil
		err := (&ProxyLease{}).change(s, "", false)
		if mode == 1 {
			if err == nil || s.saved == nil || !s.blocked {
				t.Error("discarded ambiguous return after power cut")
			}
		} else if err != nil || s.saved != nil {
			t.Error("retained safe journal", mode, err)
		}
		if len(s.observed) != 0 {
			t.Error("recovery wrote twice", mode)
		}
	}
}

func TestPropertyPreflightVetoSurvivesRestart(t *testing.T) {
	mockProxyIO(t)
	for i := range 16 {
		s := journal()
		var lease ProxyLease
		intent := captureProxyConsent(s)
		s.live = proxyState{3, fmt.Sprintf("foreign.invalid:%d", 21000+i)}
		start := func(string) (guardProcess, error) {
			t.Fatal("guard started after failed permission check")
			return guardProcess{}, nil
		}
		if err := lease.applyWatched(s, &proxyGuard{}, start, sessionEP, intent, nil); !errors.Is(err, ErrProxyYielded) || !s.blocked || len(s.observed) != 0 {
			t.Errorf("veto lost: %d %v", i, err)
		}
	}
}

func TestPropertyWriteBoundary(t *testing.T) {
	mockProxyIO(t)
	for iteration := range 16 {
		for _, release := range []bool{false, true} {
			for _, mode := range []string{"address", "disabled", "policy", "aba", "control", "post"} {
				s := journal()
				l := &ProxyLease{owner: "test"}
				if release {
					if err := l.change(s, sessionEP, true); err != nil {
						t.Fatal(err)
					}
					s.observed = nil
				}
				foreign := proxyState{3, fmt.Sprintf("foreign.invalid:%d", 23111+iteration)}
				before := s.live
				s.beforeSet = func() {
					s.beforeSet = nil
					switch mode {
					case "address":
						s.live = foreign
					case "disabled":
						s.live = proxyState{1, before.Server}
					case "policy":
						s.hash[iteration] ^= 0x80
					case "aba":
						s.live = foreign
						s.live = before
						s.changed = true
					case "post":
						s.afterSet = func() { s.live = foreign }
					}
				}
				endpoint := sessionEP
				if release {
					endpoint = ""
				}
				err := l.change(s, endpoint, true)
				switch {
				case mode == "control":
					if err != nil || len(s.observed) != 1 || s.blocked {
						t.Fatal(mode, release, err)
					}
				case mode == "post":
					if s.live != foreign || !s.blocked || len(s.observed) != 1 {
						t.Fatal(mode, release, err)
					}
				case release && mode == "aba":
					if err == nil || len(s.observed) != 0 || s.saved == nil {
						t.Fatal("unstable restore lost receipt")
					}
				case release && mode == "policy":
					if err != nil || len(s.observed) != 1 || s.live != (proxyState{1, ""}) || !s.blocked {
						t.Fatal(mode, release, s.observed, err)
					}
				default:
					if len(s.observed) != 0 || !s.blocked || s.saved != nil || (!release && !errors.Is(err, ErrProxyYielded)) || release && err != nil {
						t.Fatal("write despite observed transition", mode, release, s.observed, err)
					}
				}
			}
		}
	}
}

func TestPropertyCorrectionMustBeConfirmed(t *testing.T) {
	mockProxyIO(t)
	for _, ignored := range []bool{true, false} {
		s := journal()
		l := &ProxyLease{owner: "test"}
		if err := l.change(s, sessionEP, true); err != nil {
			t.Fatal(err)
		}
		s.afterSet = func() { s.afterSet = nil; s.ignore = ignored; s.start[priorEP]++ }
		s.observed = nil
		err := l.change(s, "", false)
		if len(s.observed) != 2 || (err != nil) != ignored || (s.saved != nil) != ignored {
			t.Fatalf("ignored %v error %v journal %v writes %+v", ignored, err, s.saved != nil, s.observed)
		}
		if ignored && (s.saved.Unverified == nil || *s.saved.Unverified != s.live) {
			t.Fatal("no pending correction after ignored write")
		}
	}
}

func TestPropertyReappearingProxyCannotRestoreOldOwner(t *testing.T) {
	mockProxyIO(t)
	for _, replaced := range []bool{true, false} {
		s := journal()
		l := ProxyLease{owner: "test"}
		if err := l.change(s, sessionEP, true); err != nil {
			t.Fatal(err)
		}
		if err := l.relinquish(s, sessionEP); err != nil {
			t.Fatal(err)
		}
		if !s.blocked || s.saved == nil || !s.saved.Withdrawn {
			t.Fatal("withdrawal lost")
		}
		raw, _ := json.Marshal(s.saved)
		reloadReceipt(t, s, raw)
		s.observed = nil
		if replaced {
			s.start[sessionEP]++
		} else {
			s.pids[sessionEP], s.start[sessionEP] = 0, 0
		}
		if err := (&ProxyLease{}).change(s, "", false); err != nil {
			t.Fatal(err)
		}
		if replaced && len(s.observed) > 0 || !replaced && s.live != (proxyState{1, ""}) || s.saved != nil {
			t.Fatal("used an obsolete restoration permission", replaced)
		}
	}
}

func TestPropertyPreparedIsNotAConfirmedOwner(t *testing.T) {
	mockProxyIO(t)
	for _, child := range []string{"exited", "replaced", "stopping"} {
		for _, external := range []bool{false, true} {
			s := journal()
			l := ProxyLease{owner: "one"}
			if err := l.change(s, sessionEP, true); err != nil {
				t.Fatal(err)
			}
			if s.saved.Pending {
				t.Fatal("unconfirmed successful write")
			}
			reloadReceipt(t, s, s.pending)
			if !s.saved.Pending {
				t.Fatal("no prepared state before write")
			}
			s.observed = nil
			switch child {
			case "replaced":
				s.start[sessionEP]++
			case "exited":
				s.start[sessionEP] = 0
				s.pids[sessionEP] = 0
			}
			if external {
				s.live = proxyState{3, "other.invalid:8899"}
			}
			before := s.live
			fresh := ProxyLease{}
			if err := fresh.change(s, "", false); err != nil {
				t.Fatal(err)
			}
			if !s.blocked || !fresh.yielded || s.saved != nil {
				t.Fatal("automatic permission resurrected")
			}
			if external || child == "replaced" {
				if s.live != before || len(s.observed) != 0 {
					t.Fatal("changed a competing manager")
				}
			} else if s.live != (proxyState{1, ""}) {
				t.Fatal("reactivated the prior manager from an unconfirmed receipt")
			}
		}
	}
}

func TestPropertyWriteRefusesUnconfirmedInputs(t *testing.T) {
	mockProxyIO(t)
	for bits := 0; bits < 64; bits++ {
		s := journal()
		w := proxyWrite{from: s.live, to: proxyState{3, sessionEP}, policy: s.hash}
		if bits&1 != 0 {
			s.live.Flags ^= 4
		}
		if bits&2 != 0 {
			s.live.Server = "other.invalid:8855"
		}
		if bits&4 != 0 {
			s.hash[bits%32] ^= 128
		}
		if bits&8 != 0 {
			s.writes = 1
			s.verify = func() error { return errProbe }
		}
		err := w.check(s, func() (bool, error) {
			if bits&16 != 0 {
				return false, errProbe
			}
			return bits&32 != 0, nil
		})
		if (err == nil) != (bits == 0) {
			t.Fatalf("%06b: unexpected write permission %v", bits, err)
		}
	}
}

type failedJournal struct {
	*journalStore
	rejectSave int
	saves      int
}

func (f *failedJournal) save(r *proxyReceipt) error {
	f.saves++
	if f.saves == f.rejectSave {
		return errProbe
	}
	if r == nil {
		return f.idStore.save(nil)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	var cloned proxyReceipt
	if err = json.Unmarshal(raw, &cloned); err != nil {
		return err
	}
	return f.idStore.save(&cloned)
}
func TestPropertyReceiptPersistenceFaults(t *testing.T) {
	mockProxyIO(t)
	for _, fail := range []int{1, 2} {
		s := &failedJournal{journalStore: journal(), rejectSave: fail}
		before := s.live
		l := ProxyLease{owner: "fixture"}
		err := l.change(s, sessionEP, true)
		if !errors.Is(err, errProbe) || s.live != before || s.saved != nil {
			t.Fatalf("write %d: state %+v journal %v error %v", fail, s.live, s.saved != nil, err)
		}
	}
}
func TestPropertyLegacyPACAndLateWithdraw(t *testing.T) {
	mockProxyIO(t)
	for mode := range 4 {
		s := &failedJournal{journalStore: journal()}
		l := ProxyLease{owner: "fixture"}
		s.live.Flags = 7
		if err := l.change(s, sessionEP, true); err != nil {
			t.Fatal(err)
		}
		applied := s.live
		switch mode {
		case 0:
			s.saved.PolicyHash = [32]byte{}
		case 1:
			s.live = proxyState{3, "other.invalid:80"}
			if err := l.relinquish(s, sessionEP); err != nil {
				t.Fatal(err)
			}
			s.live = applied
		case 2:
			s.rejectSave = s.saves + 1
			if err := l.relinquish(s, sessionEP); !errors.Is(err, errProbe) {
				t.Fatal("control", err)
			}
		case 3:
			l.Withdraw()
		}
		s.pids[sessionEP], s.start[sessionEP] = 0, 0
		s.observed = nil
		if err := l.change(s, "", false); err != nil || len(s.observed) != 1 || s.live != (proxyState{1, ""}) || !s.blocked || s.saved != nil {
			t.Errorf("mode %d: %+v err=%v", mode, s.observed, err)
		}
	}
}
func TestPropertyCorrectionRestartChecksEverySibling(t *testing.T) {
	mockProxyIO(t)
	const sibling = "127.0.0.1:18992"
	s := journal()
	s.pids[sibling], s.start[sibling] = 25, 259
	s.live = proxyState{3, "http=" + priorEP + ";https=" + sibling}
	l := ProxyLease{owner: "fixture"}
	if err := l.change(s, sessionEP, true); err != nil {
		t.Fatal(err)
	}
	calls := 0
	s.afterSet = func() {
		calls++
		if calls == 1 {
			s.start[priorEP]++
		} else {
			s.start[sibling]++
		}
	}
	if err := l.change(s, "", false); err == nil || calls != 2 {
		t.Fatal("lost correction", calls, err)
	}
	reloadReceipt(t, s, s.pending)
	if err := (&ProxyLease{}).change(s, "", false); err == nil || s.saved == nil || !s.blocked {
		t.Fatal("cleared sibling after owner changed", err)
	}
}

// WinINet errors do not prove that none of the requested fields was written.
type partialWrite struct {
	*journalStore
	effect string
}

func (s *partialWrite) set(w proxyWrite) error {
	if w.to.Server != sessionEP {
		return s.journalStore.set(w)
	}
	before := s.live
	if err := s.journalStore.set(w); err != nil {
		return err
	}
	switch s.effect {
	case "no-write":
		s.live = before
	case "old-flags":
		s.live.Flags = before.Flags
	case "other":
		s.live = proxyState{3, "other.invalid:8080"}
	case "new-process":
		s.start[sessionEP]++
	}
	return errProbe
}

func TestPropertyUncertainWriteAndChildExit(t *testing.T) {
	mockProxyIO(t)
	for _, effect := range []string{"applied", "old-flags", "no-write", "other", "new-process"} {
		for _, restart := range []bool{false, true} {
			for _, newer := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%t/%t", effect, restart, newer), func(t *testing.T) {
					s := &partialWrite{journalStore: journal(), effect: effect}
					l := ProxyLease{owner: "fixture"}
					start := s.live
					if err := l.change(s, sessionEP, true); !errors.Is(err, errProbe) {
						t.Fatalf("lost native write error: %v", err)
					}
					if s.saved == nil || !s.saved.Pending || len(s.observed) != 1 {
						t.Fatal("uncertain write lost its intent before child exit")
					}
					if restart {
						l = ProxyLease{}
					}
					if effect != "new-process" {
						s.pids[sessionEP], s.start[sessionEP] = 0, 0
					}
					want := proxyState{1, ""}
					switch effect {
					case "old-flags":
						want = withoutManualProxy(start)
					case "no-write":
						want = start
					case "new-process", "other":
						want = s.live
					}
					if newer {
						s.live = proxyState{3, "new.invalid:8777"}
						want = s.live
					}
					if err := l.change(s, "", false); err != nil || s.live != want || s.saved != nil {
						t.Fatalf("after child exit live=%+v want=%+v receipt=%t err=%v", s.live, want, s.saved != nil, err)
					}
					for _, v := range s.observed[1:] {
						if v.Flags&proxyTypeProxy != 0 || newer {
							t.Fatalf("unconfirmed write restored a stale manager: %+v", v)
						}
					}
				})
			}
		}
	}
}

type effectsStore struct {
	*journalStore
	notifies  int
	savedHook func()
}

func (s *effectsStore) refresh() error { s.notifies++; return nil }
func (s *effectsStore) save(r *proxyReceipt) error {
	err := s.journalStore.save(r)
	if r == nil && s.savedHook != nil {
		s.savedHook()
	}
	return err
}
func TestPropertyHandoffSideEffects(t *testing.T) {
	mockProxyIO(t)
	for _, stage := range []string{"before", "after", "correction", "journal", "owner", "policy", "control"} {
		t.Run(stage, func(t *testing.T) {
			s := &effectsStore{journalStore: journal()}
			l := ProxyLease{owner: "test"}
			prior := s.live
			if err := l.change(s, sessionEP, true); err != nil {
				t.Fatal(err)
			}
			s.observed = nil
			s.notifies = 0
			flushes := 0
			flushDNSCacheImpl = func() error { flushes++; return nil }
			third := proxyState{3, "another.invalid:8988"}
			takeover := func() { s.live = third }
			switch stage {
			case "before":
				takeover()
			case "after":
				s.afterSet = takeover
			case "correction":
				s.afterSet = func() { s.start[priorEP]++; s.afterSet = takeover }
			case "journal":
				s.savedHook = takeover
			case "owner":
				third = prior
				s.savedHook = func() { s.start[priorEP]++ }
			case "policy":
				third = prior
				s.savedHook = func() { s.hash[0]++ }
			}
			err := l.change(s, "", false)
			if err != nil || s.saved != nil {
				t.Fatal("bad journal", err)
			}
			if stage == "control" {
				if s.live != prior || flushes != 1 || s.notifies != 1 || len(s.observed) != 1 {
					t.Fatal("missing normal cleanup")
				}
			} else if !s.blocked || s.live != third || flushes != 0 || stage == "before" && (s.notifies != 0 || len(s.observed) != 0) {
				t.Fatalf("unexpected side effect on handoff: live=%v refresh=%d flush=%d", s.live, s.notifies, flushes)
			}
		})
	}
}
