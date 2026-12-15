package platform

import (
	"errors"
	"math/rand/v2"
	"testing"
)

type faultProxyStore struct {
	live           proxyState
	saved          *proxyReceipt
	failSet        bool
	failRefresh    bool
	failSnapAt     int // 1-based snapshot call index to fail; 0 disables
	snapCalls      int
	externalOnSave *proxyState
}

func (f *faultProxyStore) snapshot() (proxyState, error) {
	f.snapCalls++
	if f.failSnapAt > 0 && f.snapCalls == f.failSnapAt {
		return proxyState{}, errors.New("injected snapshot failure")
	}
	return f.live, nil
}

func (f *faultProxyStore) set(s proxyWrite) error {
	if f.failSet {
		f.failSet = false
		return errors.New("injected set failure")
	}
	f.live = s.to
	return nil
}

func (f *faultProxyStore) receipt() (*proxyReceipt, error) { return f.saved, nil }

func (f *faultProxyStore) save(r *proxyReceipt) error {
	f.saved = r
	if r != nil && f.externalOnSave != nil {
		f.live = *f.externalOnSave
	}
	return nil
}

func (f *faultProxyStore) refresh() error {
	if f.failRefresh {
		f.failRefresh = false
		return errors.New("injected refresh failure")
	}
	return nil
}

func TestPropertyProxyStateMachine(t *testing.T) {
	origProbe := loopbackPortAlive
	origFlush := flushDNSCacheImpl
	t.Cleanup(func() {
		loopbackPortAlive = origProbe
		flushDNSCacheImpl = origFlush
	})
	flushDNSCacheImpl = func() error { return nil }

	rng := rand.New(rand.NewPCG(20261209, 99))
	livePorts := map[int]bool{7897: true}
	loopbackPortAlive = func(host string, port int) bool { return livePorts[port] }

	endpoints := []string{"127.0.0.1:17890", "127.0.0.1:17891", "127.0.0.1:17892"}
	externals := []proxyState{
		{Flags: 1, Server: ""},
		{Flags: 3, Server: "corp.proxy.example:8080"},
		{Flags: 3, Server: "127.0.0.1:7897"},
		{Flags: 11, Server: "localhost:7897"},
	}

	store := &faultProxyStore{live: proxyState{Flags: 3, Server: "corp.proxy.example:8080"}}

	for step := 0; step < 300; step++ {
		action := rng.IntN(6)
		switch action {
		case 0: // Apply proxy normally
			ep := endpoints[rng.IntN(len(endpoints))]
			initial := store.live
			err := changeProxy(store, ep, 17890, 17891, 17892)
			if errors.Is(err, ErrProxyYielded) && initial != sanitizeDeadLoopbackProxy(initial) {
				if store.live != initial || store.saved != nil {
					t.Fatalf("step %d: lost a foreign setting", step)
				}
				continue
			}
			if err != nil {
				t.Fatalf("step %d: unexpected ApplyProxy error: %v", step, err)
			}
			if store.saved == nil || store.live != (proxyState{Flags: 3, Server: ep}) {
				t.Fatalf("step %d: invalid applied state: live=%+v saved=%+v", step, store.live, store.saved)
			}
		case 1: // Restore proxy
			beforeLive := store.live
			wasExternal := store.saved != nil && store.live != store.saved.Applied && store.live.Server != store.saved.Applied.Server
			if err := changeProxy(store, ""); err != nil {
				t.Fatalf("step %d: unexpected RestoreProxy error: %v", step, err)
			}
			if store.saved != nil {
				t.Fatalf("step %d: receipt leaked after restore: %+v", step, store.saved)
			}
			if wasExternal && store.live != beforeLive {
				t.Fatalf("step %d: external proxy overwritten on restore: got %+v want %+v", step, store.live, beforeLive)
			}
			if store.live.Server == "" && store.live.Flags&proxyTypeProxy != 0 {
				t.Fatalf("step %d: proxy flag left enabled with empty server: %+v", step, store.live)
			}
			if store.live.Flags == 0 {
				t.Fatalf("step %d: restored flags became 0 (disconnects WinINet)", step)
			}
		case 2: // External proxy manager takeover
			store.live = externals[rng.IntN(len(externals))]
		case 3: // Flip loopback port liveness
			livePorts[7897] = !livePorts[7897]
		case 4: // Inject set/refresh failure during apply (from clean state)
			if store.saved != nil {
				_ = changeProxy(store, "")
			}
			baseline := store.live
			store.failSet = rng.IntN(2) == 0
			store.failRefresh = !store.failSet
			err := changeProxy(store, endpoints[0], 17890)
			// An occupied setting may be refused before the injected write.
			store.failSet, store.failRefresh = false, false
			if err == nil {
				t.Fatalf("step %d: expected injected failure", step)
			}
			if store.saved != nil {
				t.Fatalf("step %d: orphan receipt left after set/refresh failure: %+v", step, store.saved)
			}
			expected := sanitizeDeadLoopbackProxy(baseline, 17890)
			if store.live != baseline && store.live != expected {
				t.Fatalf("step %d: rollback mismatch after set/refresh failure: got %+v want %+v or %+v", step, store.live, baseline, expected)
			}
		case 5: // Inject snapshot failure after receipt save (both before set and after set)
			if store.saved != nil {
				_ = changeProxy(store, "")
			}
			baseline := store.live
			// Call #1 is initial snapshot; #2 is post-save snapshot; #3 is post-set snapshot.
			store.snapCalls = 0
			store.failSnapAt = 2 + rng.IntN(2)
			err := changeProxy(store, endpoints[1], 17891)
			store.failSnapAt = 0
			if err == nil {
				t.Fatalf("step %d: expected injected snapshot failure", step)
			}
			if store.saved != nil {
				t.Fatalf("step %d: orphan receipt leaked after snapshot failure: %+v", step, store.saved)
			}
			if store.live != baseline && store.live != sanitizeDeadLoopbackProxy(baseline, 17891) {
				t.Fatalf("step %d: state corrupted after snapshot failure: got %+v baseline %+v", step, store.live, baseline)
			}
		}
	}
}

func TestProxyRollbackFailurePreservesReceipt(t *testing.T) {
	origProbe := loopbackPortAlive
	t.Cleanup(func() { loopbackPortAlive = origProbe })
	loopbackPortAlive = func(host string, port int) bool { return false }

	baseline := proxyState{Flags: 3, Server: "corp.proxy.example:8080"}
	store := &faultProxyStore{
		live:       baseline,
		failSnapAt: 3, // Fail post-set snapshot
	}
	// Inject a set failure specifically on the rollback call (second set).
	setCalls := 0
	wrapped := &rollbackFailStore{
		faultProxyStore: store,
		failSetAt:       2,
		setCalls:        &setCalls,
	}
	err := changeProxy(wrapped, "127.0.0.1:17891", 17891)
	if err == nil {
		t.Fatal("expected snapshot + rollback error")
	}
	if store.saved == nil {
		t.Fatal("receipt was cleared despite rollback set() failure")
	}
}

type rollbackFailStore struct {
	*faultProxyStore
	failSetAt int
	setCalls  *int
}

func (r *rollbackFailStore) set(s proxyWrite) error {
	*r.setCalls++
	if *r.setCalls == r.failSetAt {
		return errors.New("injected rollback set failure")
	}
	return r.faultProxyStore.set(s)
}

func TestPropertyJournalOwnership(t *testing.T) {
	mockProxyIO(t)
	rng := rand.New(rand.NewPCG(247, 97))
	for trial := 0; trial < 512; trial++ {
		l, s := proxyWithIDs(t, priorEP)
		l.owner = "current"
		s.saved.Owner = l.owner
		s.start[sessionEP] = 1 + rng.Uint64()>>1
		s.saved.AppliedListener.Started = s.start[sessionEP]
		s.start[priorEP] = 1 + rng.Uint64()>>1
		s.saved.BeforeListeners[priorEP] = listenerID{20, s.start[priorEP]}
		mask := trial % 32
		if mask&1 != 0 {
			s.live = proxyState{3, "changed.invalid:8001"}
		}
		if mask&2 != 0 {
			s.start[sessionEP]++
		}
		if mask&4 != 0 {
			s.start[priorEP]++
		}
		if mask&8 != 0 {
			s.saved.Owner = "other"
		}
		if mask&16 != 0 {
			s.live.Flags = 1
		}
		before := s.live
		if err := l.change(s, "", false); err != nil {
			t.Fatal(trial, err)
		}
		if mask&27 != 0 {
			if s.live != before || s.writes != 0 || !l.yielded {
				t.Fatal("overwrote takeover", trial)
			}
		} else {
			want := proxyState{11, priorEP}
			if mask&4 != 0 {
				want = proxyState{9, ""}
			}
			if s.live != want || s.writes != 1 {
				t.Fatal("incorrect restoration", trial)
			}
		}
		writes := s.writes
		if err := l.change(s, "", false); err != nil || writes != s.writes {
			t.Fatal("non-idempotent recovery", trial)
		}
	}
}

func TestPropertyRouteIdentityAndDebounce(t *testing.T) {
	for bits := 0; bits < 256; bits++ {
		owner := uint64(1 + bits)
		foreign := owner + uint64(bits&1)
		if got := tunnelRouteRemains(owner, foreign, uint32(bits&2), uint32(bits&4), bits&8 != 0); got != (bits&15 == 4) {
			t.Fatal("route", bits)
		}
		var f tunnelFailures
		for i := 0; i < 8; i++ {
			if f.failed(bits&(1<<i) != 0) != (i > 0 && (bits>>(i-1))&3 == 0) {
				t.Fatal("missed heartbeat", bits, i)
			}
		}
	}
}
