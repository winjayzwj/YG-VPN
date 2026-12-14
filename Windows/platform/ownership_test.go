package platform

import (
	"errors"
	"testing"
)

// Interleave another manager or a read failure after the native write.
type ownershipStore struct {
	fakeProxy
	writes int
	verify func() error
}

func (s *ownershipStore) set(state proxyState) error {
	s.writes++
	return s.fakeProxy.set(state)
}

func (s *ownershipStore) snapshot() (proxyState, error) {
	if s.writes != 0 && s.verify != nil {
		if err := s.verify(); err != nil {
			return proxyState{}, err
		}
	}
	return s.live, nil
}

func TestProxyOwnership(t *testing.T) {
	probe, flush := loopbackPortAlive, flushDNSCacheImpl
	t.Cleanup(func() { loopbackPortAlive, flushDNSCacheImpl = probe, flush })
	flushDNSCacheImpl = func() error { return nil }

	applied := proxyState{3, "127.0.0.1:17890"}
	before := proxyState{11, "127.0.0.1:7897"}
	external := proxyState{3, "127.0.0.1:9999"}
	readErr := errors.New("cannot read proxy")
	for _, tc := range []struct {
		name   string
		live   proxyState
		fault  error
		want   proxyState
		writes int
	}{
		{"takeover visible at verification", external, nil, external, 1},
		{"takeover during failed verification", external, readErr, external, 1},
		{"disabled during failed verification", proxyState{1, applied.Server}, readErr, proxyState{1, applied.Server}, 1},
		{"previous port died before rollback", applied, readErr, proxyState{9, ""}, 2},
		{"new flags on session port", proxyState{11, applied.Server}, nil, proxyState{9, ""}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &ownershipStore{}
			s.live = before
			loopbackPortAlive = func(_ string, port int) bool {
				return port == 17890 || (port == 7897 && s.writes == 0)
			}
			s.verify = func() error {
				s.verify = nil
				s.live = tc.live
				return tc.fault
			}
			err := changeProxy(s, applied.Server, 17890)
			if err == nil || (tc.fault != nil && !errors.Is(err, tc.fault)) {
				t.Fatalf("apply error = %v", err)
			}
			if s.live != tc.want || s.writes != tc.writes || s.saved != nil {
				t.Fatalf("live=%+v writes=%d receipt=%+v", s.live, s.writes, s.saved)
			}
		})
	}

	t.Run("unreadable until restart", func(t *testing.T) {
		s := &ownershipStore{}
		s.live = before
		loopbackPortAlive = func(string, int) bool { return true }
		s.verify = func() error { return readErr }
		err := changeProxy(s, applied.Server, 17890)
		if !errors.Is(err, readErr) || s.live != applied || s.writes != 1 || s.saved == nil {
			t.Fatalf("blind rollback or lost receipt: err=%v live=%+v writes=%d receipt=%+v", err, s.live, s.writes, s.saved)
		}
		s.verify = nil
		for range 2 {
			if err := changeProxy(s, ""); err != nil {
				t.Fatal(err)
			}
		}
		if s.live != before || s.saved != nil || s.writes != 2 {
			t.Fatalf("after restart: live=%+v writes=%d receipt=%+v", s.live, s.writes, s.saved)
		}
	})

	t.Run("flags changed during restore probe", func(t *testing.T) {
		s := &ownershipStore{}
		s.live, s.saved = applied, &proxyReceipt{Before: before, Applied: applied}
		loopbackPortAlive = func(_ string, port int) bool {
			if port == 7897 {
				s.live.Flags = 15
			}
			return false
		}
		if err := changeProxy(s, ""); err != nil || s.live != (proxyState{13, ""}) || s.saved != nil {
			t.Fatalf("restore: err=%v live=%+v receipt=%+v", err, s.live, s.saved)
		}
	})

	t.Run("repeated change leaves recovery pending", func(t *testing.T) {
		s := &ownershipStore{}
		s.live, s.saved = applied, &proxyReceipt{Before: before, Applied: applied}
		loopbackPortAlive = func(_ string, port int) bool {
			if port == 7897 {
				s.live.Flags = 11
			} else {
				s.live.Flags = 15
			}
			return false
		}
		if err := changeProxy(s, ""); err == nil || s.saved == nil || s.writes != 0 {
			t.Fatalf("unstable restore: err=%v writes=%d receipt=%+v", err, s.writes, s.saved)
		}
		loopbackPortAlive = func(string, int) bool { return true }
		if err := changeProxy(s, ""); err != nil || s.live != (proxyState{15, applied.Server}) || s.saved != nil || s.writes != 0 {
			t.Fatalf("live replacement: err=%v live=%+v receipt=%+v", err, s.live, s.saved)
		}
	})
}

func TestProxyLeaseDoesNotReclaimAfterTakeover(t *testing.T) {
	probe, flush := loopbackPortAlive, flushDNSCacheImpl
	t.Cleanup(func() { loopbackPortAlive, flushDNSCacheImpl = probe, flush })
	loopbackPortAlive = func(string, int) bool { return true }
	flushDNSCacheImpl = func() error { return nil }
	original := proxyState{3, "127.0.0.1:7890"}
	other := proxyState{11, "127.0.0.1:10809"}
	const endpoint = "127.0.0.1:7897"
	for _, tc := range []string{"automatic startup", "user took over", "changed during wait", "clean restart", "explicit"} {
		t.Run(tc, func(t *testing.T) {
			var l ProxyLease
			s := &fakeProxy{live: original}
			if tc != "automatic startup" {
				if err := l.change(s, endpoint, true); err != nil {
					t.Fatal(err)
				}
				if tc == "user took over" || tc == "explicit" {
					s.live = other
				}
				if err := l.change(s, "", false); err != nil {
					t.Fatal(err)
				}
				if tc == "changed during wait" {
					s.live = other
				}
			}
			snapshot := s.live
			err := l.change(s, endpoint, tc == "explicit")
			if tc == "explicit" || tc == "clean restart" {
				if err != nil || s.live.Server != endpoint {
					t.Fatal(tc, s.live, err)
				}
			} else if !errors.Is(err, ErrProxyYielded) || s.live != snapshot || s.saved != nil {
				t.Fatal(tc, s.live, s.saved, err)
			}
		})
	}
}
