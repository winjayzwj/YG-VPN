package platform

import (
	"encoding/json"
	"errors"
	"testing"
)

const (
	sessionEP = "127.0.0.1:17890"
	priorEP   = "127.0.0.1:17891"
)

var errProbe = errors.New("injected read failure")

func mockProxyIO(t *testing.T) {
	t.Helper()
	probe, flush := loopbackPortAlive, flushDNSCacheImpl
	t.Cleanup(func() { loopbackPortAlive, flushDNSCacheImpl = probe, flush })
	loopbackPortAlive = func(string, int) bool { return true }
	flushDNSCacheImpl = func() error { return nil }
}

type releaseStore struct {
	ownershipStore
	afterRefresh func()
}

func (s *releaseStore) refresh() error {
	if s.afterRefresh != nil {
		s.afterRefresh()
	}
	return nil
}

func TestProxyReleaseVerification(t *testing.T) {
	mockProxyIO(t)
	applied := proxyState{3, sessionEP}
	prior := proxyState{9, ""}
	third := proxyState{3, "other.example:90"}
	for _, mode := range []string{"ignored", "read failed", "repeated flags", "third party", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			var l ProxyLease
			s := &releaseStore{}
			s.live = prior
			if err := l.change(s, sessionEP, true); err != nil {
				t.Fatal(err)
			}
			s.writes = 0
			s.afterRefresh = func() {
				switch mode {
				case "ignored":
					s.live = applied
				case "read failed":
					s.verify = func() error { return errProbe }
				case "repeated flags":
					s.live = proxyState{11, sessionEP}
				case "third party":
					s.live = third
				case "disabled":
					s.live = proxyState{1, sessionEP}
				}
			}
			err := l.change(s, "", false)
			s.afterRefresh, s.verify = nil, nil
			if mode == "third party" || mode == "disabled" {
				want := third
				if mode == "disabled" {
					want = proxyState{1, sessionEP}
				}
				if err != nil || s.live != want || s.saved != nil || s.writes != 1 || !l.yielded {
					t.Fatalf("lost takeover: live=%+v writes=%d yielded=%v err=%v", s.live, s.writes, l.yielded, err)
				}
				s.live = prior
				if err := l.change(s, sessionEP, false); !errors.Is(err, ErrProxyYielded) || s.writes != 1 {
					t.Fatal("unattended reclaim")
				}
				return
			}
			if err == nil || s.saved == nil || mode == "read failed" && !errors.Is(err, errProbe) {
				t.Fatalf("release lost pending receipt: err=%v saved=%t", err, s.saved != nil)
			}
			if mode == "repeated flags" {
				s.afterRefresh = func() { s.live = applied }
				if err := l.change(s, "", false, 17890); err == nil || s.saved == nil {
					t.Fatal("lost receipt on second conflict")
				}
				s.afterRefresh = nil
			}
			for range 2 {
				if err := l.change(s, "", false); err != nil {
					t.Fatal(err)
				}
			}
			wantWrites := map[string]int{"read failed": 1, "ignored": 2, "repeated flags": 3}[mode]
			if s.live != prior || s.saved != nil || s.writes != wantWrites {
				t.Fatalf("retry live=%+v writes=%d", s.live, s.writes)
			}
		})
	}
}

// The fake table is independent of socket liveness. A PID may also be reused.
type idStore struct {
	onListener func(string)
	onRead     func()
	ownershipStore
	pids  map[string]uint32
	start map[string]uint64
	fault string
}

func (s *idStore) snapshot() (proxyState, error) {
	if s.onRead != nil {
		s.onRead()
	}
	return s.ownershipStore.snapshot()
}

func (s *idStore) listener(endpoint string, requireChild bool) (uint32, uint64, error) {
	if s.onListener != nil {
		s.onListener(endpoint)
	}
	if s.fault == endpoint || requireChild && s.pids[endpoint] != 10 {
		return 0, 0, errProbe
	}
	return s.pids[endpoint], s.start[endpoint], nil
}

func proxyWithIDs(t *testing.T, before string) (*ProxyLease, *idStore) {
	t.Helper()
	s := &idStore{pids: map[string]uint32{sessionEP: 10, priorEP: 20}, start: map[string]uint64{sessionEP: 101, priorEP: 201}}
	s.live = proxyState{11, before}
	l := &ProxyLease{}
	if err := l.change(s, sessionEP, true, 17890); err != nil {
		t.Fatal(err)
	}
	// Simulate loading a durable receipt in another process.
	data, err := json.Marshal(s.saved)
	if err != nil {
		t.Fatal(err)
	}
	s.saved = nil
	if err := json.Unmarshal(data, &s.saved); err != nil {
		t.Fatal(err)
	}
	s.writes = 0
	return l, s
}

func TestProxySessionListenerIdentity(t *testing.T) {
	mockProxyIO(t)
	for _, mode := range []string{"replaced", "PID reused", "lookup failed", "same child with PAC", "retry same endpoint", "exited"} {
		t.Run(mode, func(t *testing.T) {
			l, s := proxyWithIDs(t, priorEP)
			switch mode {
			case "replaced":
				s.pids[sessionEP]++
			case "PID reused":
				s.start[sessionEP]++
			case "lookup failed":
				s.fault = sessionEP
			case "same child with PAC":
				s.live.Flags = 11
			case "exited":
				s.pids[sessionEP], s.start[sessionEP] = 0, 0
			case "retry same endpoint":
				s.pids[sessionEP]++
				if err := l.change(s, sessionEP, false); !errors.Is(err, ErrProxyYielded) || s.writes != 0 {
					t.Fatalf("adopted replacement: %v", err)
				}
				return
			}
			err := l.change(s, "", false)
			if mode == "lookup failed" {
				if !errors.Is(err, errProbe) || s.saved == nil || s.writes != 0 {
					t.Fatalf("blind restore: %v", err)
				}
				s.fault = ""
				err = l.change(s, "", false)
			}
			if err != nil || s.saved != nil {
				t.Fatalf("release: %v", err)
			}
			switch mode {
			case "exited", "lookup failed":
				if s.live != (proxyState{11, priorEP}) {
					t.Fatal("lost verified original")
				}
			case "same child with PAC":
				if s.live != (proxyState{9, ""}) {
					t.Fatal("left session active")
				}
			default:
				if s.writes != 0 || !l.yielded || s.live != (proxyState{3, sessionEP}) {
					t.Fatalf("overwrote replacement: %+v", s.live)
				}
				s.live = proxyState{11, priorEP}
				if !errors.Is(l.change(s, sessionEP, false), ErrProxyYielded) {
					t.Fatal("reclaimed on reconnect")
				}
			}
		})
	}
}

func TestPriorListenerIdentity(t *testing.T) {
	mockProxyIO(t)
	const remote = "https=corp.example:90"
	const mixed = "http=" + priorEP + ";" + remote
	for _, mode := range []string{"same", "replaced", "PID reused", "unknown", "legacy", "localhost conflict", "replaced while idle"} {
		t.Run(mode, func(t *testing.T) {
			before := mixed
			if mode == "localhost conflict" {
				before = "http=localhost:17891;" + remote
			}
			l, s := proxyWithIDs(t, before)
			switch mode {
			case "replaced":
				s.pids[priorEP]++
			case "PID reused":
				s.start[priorEP]++
			case "unknown":
				s.fault = priorEP
			case "legacy":
				s.saved = &proxyReceipt{Before: s.saved.Before, Applied: s.saved.Applied}
				s.pids[sessionEP], s.start[sessionEP] = 0, 0
			case "localhost conflict":
				s.pids["[::1]:17891"], s.start["[::1]:17891"] = 42, 300
			}
			if err := l.change(s, "", false); err != nil {
				t.Fatal(err)
			}
			want := remote
			if mode == "same" || mode == "replaced while idle" {
				want = before
			}
			if s.live != (proxyState{11, want}) || s.saved != nil {
				t.Fatalf("unsafe restore: %+v", s.live)
			}
			if mode == "replaced while idle" {
				s.start[priorEP]++
			}
			active := s.live
			err := l.change(s, sessionEP, false)
			if mode == "same" {
				if err != nil || s.live.Server != sessionEP {
					t.Fatalf("clean reconnect: %v", err)
				}
			} else if !errors.Is(err, ErrProxyYielded) || s.live != active {
				t.Fatalf("unsafe reconnect: %v", err)
			}
		})
	}
}

func TestProxyIdentityRaces(t *testing.T) {
	mockProxyIO(t)
	for _, mode := range []string{"wrong child", "changed before set", "changed during apply", "changed before release", "prior changed before release", "unavailable at capture"} {
		t.Run(mode, func(t *testing.T) {
			s := &idStore{pids: map[string]uint32{sessionEP: 10, priorEP: 20}, start: map[string]uint64{sessionEP: 101, priorEP: 201}}
			s.live = proxyState{3, priorEP}
			l := &ProxyLease{}
			switch mode {
			case "wrong child":
				s.pids[sessionEP]++
			case "changed before set":
				s.onRead = func() {
					if s.saved != nil {
						s.pids[sessionEP]++
					}
				}
			case "changed during apply":
				s.verify = func() error { s.verify = nil; s.pids[sessionEP]++; return nil }
			case "unavailable at capture":
				s.fault = priorEP
			}
			err := l.change(s, sessionEP, true)
			switch mode {
			case "wrong child", "changed before set", "unavailable at capture":
				if err == nil || s.saved != nil || s.writes != 0 {
					t.Fatalf("unverified listener written: %v", err)
				}
			case "changed during apply":
				if err == nil || s.saved != nil || s.writes != 1 {
					t.Fatalf("adopted or overwrote stranger: %v", err)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
				s.fault = ""
				reads := 0
				s.onRead = func() {
					reads++
					if reads != 2 {
						return
					}
					if mode == "changed before release" {
						s.pids[sessionEP]++
					}
					if mode == "prior changed before release" {
						s.start[priorEP]++
					}
				}
				if err := l.change(s, "", false); err != nil {
					t.Fatal(err)
				}
				if mode == "changed before release" {
					if s.writes != 1 || !l.yielded {
						t.Fatal("wrote after takeover")
					}
				} else if s.live != (proxyState{1, ""}) {
					t.Fatal("restored unconfirmed old port")
				}
			}
		})
	}
}

func TestProxyAutomaticReclaimDuringFlush(t *testing.T) {
	mockProxyIO(t)
	l, s := proxyWithIDs(t, priorEP)
	if err := l.change(s, "", false); err != nil {
		t.Fatal(err)
	}
	s.writes = 0
	s.onRead = func() {
		if s.saved != nil {
			s.start[priorEP]++
		}
	}
	if err := l.change(s, sessionEP, false); !errors.Is(err, ErrProxyYielded) || s.writes != 0 || s.saved != nil {
		t.Fatalf("reclaimed a changed listener: %v", err)
	}
}

func TestProxyRepeatedRefreshConflict(t *testing.T) {
	mockProxyIO(t)
	s := &releaseStore{}
	s.live = proxyState{1, ""}
	s.saved = &proxyReceipt{Applied: proxyState{3, sessionEP}, Before: s.live}
	s.afterRefresh = func() { s.live = s.saved.Applied }
	if err := changeProxy(s, ""); err == nil || s.saved == nil || s.writes != 0 {
		t.Fatal("lost pending release when session reappeared on refresh")
	}
}

func TestProxyNeverRecordsSessionAsPrior(t *testing.T) {
	mockProxyIO(t)
	_, s := proxyWithIDs(t, priorEP)
	s.saved = nil
	s.live = proxyState{3, sessionEP}
	if err := changeProxy(s, sessionEP); !errors.Is(err, ErrProxyYielded) || s.saved != nil || s.writes != 0 || s.live != (proxyState{3, sessionEP}) {
		t.Fatal("claimed pre-existing setting on the child port", err)
	}
}

func TestProxyTakeoverDuringListenerCheck(t *testing.T) {
	mockProxyIO(t)
	l, s := proxyWithIDs(t, priorEP)
	external := proxyState{3, "other.example:80"}
	s.onListener = func(ep string) {
		if ep == sessionEP {
			s.live = external
		}
	}
	if err := l.change(s, "", false); err != nil || s.live != external || s.writes != 0 || !l.yielded {
		t.Fatal("overwrote setting changed during identity check", err)
	}
}

func TestProxyRollbackRechecksBothLocalhostFamilies(t *testing.T) {
	mockProxyIO(t)
	const ipv6 = "[::1]:17891"
	s := &idStore{pids: map[string]uint32{sessionEP: 10, priorEP: 20, ipv6: 20}, start: map[string]uint64{sessionEP: 101, priorEP: 202, ipv6: 202}}
	s.live = proxyState{11, "localhost:17891"}
	s.verify = func() error {
		s.verify = nil
		s.pids[priorEP], s.start[priorEP] = 30, 303
		return errProbe
	}
	if err := changeProxy(s, sessionEP, 17890); !errors.Is(err, errProbe) || s.saved != nil || s.live != (proxyState{9, ""}) {
		t.Fatal("rollback exposed unknown IPv4 replacement", err)
	}
}

func TestProxyYieldDoesNotFlush(t *testing.T) {
	mockProxyIO(t)
	l, s := proxyWithIDs(t, priorEP)
	flushDNSCacheImpl = func() error { t.Fatal("flushed for a foreign listener"); return nil }
	s.pids[sessionEP]++
	if err := l.change(s, "", false); err != nil {
		t.Fatal(err)
	}
}
