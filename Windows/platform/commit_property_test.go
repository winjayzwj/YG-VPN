package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

// An explicit request authorizes the first observed owner of an endpoint,
// including when several host spellings map to the same listener.
func TestPropertyMixedAliasCapture(t *testing.T) {
	mockProxyIO(t)
	for _, other := range []string{"127.0.0.1", "127.1", "0177.01", "0x7F.0x1"} {
		for _, idle := range []bool{false, true} {
			s := journal()
			s.live.Server = "http=localhost:17891;https=" + other + ":17891"
			if idle {
				s.pids["[::1]:17891"], s.start["[::1]:17891"] = 20, 201
				s.pids[priorEP], s.start[priorEP] = 0, 0
			}
			reads := 0
			s.onListener = func(ep string) {
				if ep == priorEP {
					reads++
					if reads == 2 {
						s.pids[priorEP], s.start[priorEP] = 20, 201
						if !idle {
							s.start[priorEP]++
						}
					}
				}
			}
			if captureProxyConsent(s).before != nil {
				t.Errorf("owner changed under %q, idle=%v", other, idle)
			}
		}
	}
}

func TestPropertyFinalListenerChecks(t *testing.T) {
	mockProxyIO(t)
	for _, kind := range []string{"prior-third", "prior-edge", "session-read", "session-edge", "claim-child", "claim-prior", "policy-owner", "same-owner", "transient-read", "legacy-alias"} {
		t.Run(kind, func(t *testing.T) {
			for _, flags := range []uint32{3, 11} {
				s := journal()
				s.live.Flags = flags
				l := ProxyLease{owner: "fixture"}
				initial := s.live
				if kind == "claim-child" || kind == "claim-prior" {
					addr := sessionEP
					if kind == "claim-prior" {
						addr = priorEP
					}
					s.beforeSet = func() { s.beforeSet = nil; s.start[addr]++ }
					if err := l.change(s, sessionEP, true); err == nil || len(s.observed) != 0 || s.live != initial {
						t.Fatalf("precommit swap: writes=%v err=%v", s.observed, err)
					}
					continue
				}
				if err := l.change(s, sessionEP, true); err != nil {
					t.Fatal(err)
				}
				active := s.live
				s.observed = nil
				polls := 0
				switch kind {
				case "prior-third":
					s.onListener = func(ep string) {
						if ep == sessionEP {
							polls++
							if polls == 3 {
								s.start[priorEP]++
							}
						}
					}
				case "prior-edge":
					s.beforeSet = func() { s.beforeSet = nil; s.start[priorEP]++ }
				case "session-read":
					s.onRead = func() {
						polls++
						if polls == 4 {
							s.start[sessionEP]++
						}
					}
				case "session-edge":
					s.beforeSet = func() { s.beforeSet = nil; s.start[sessionEP]++ }
				case "policy-owner":
					s.afterSet = func() { s.afterSet = nil; s.start[priorEP]++; s.hash[0]++ }
				case "transient-read":
					s.onListener = func(ep string) {
						if ep == priorEP {
							polls++
							s.fault = ""
							if polls == 1 {
								s.fault = priorEP
							}
						}
					}
				case "legacy-alias":
					initial.Server = "127.1:17891"
					s.saved.Before = initial
					s.saved.BeforeListeners = nil
				}
				if err := l.change(s, "", false); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "session-read", "session-edge":
					if s.live != active || len(s.observed) != 0 {
						t.Fatal("overwrote new listener", s.observed)
					}
				case "prior-third", "prior-edge":
					if s.live != withoutManualProxy(initial) || len(s.observed) != 1 || s.observed[0] != s.live {
						t.Fatal("exposed a different process", s.observed)
					}
				case "policy-owner":
					if s.live != initial || len(s.observed) != 1 || !s.blocked {
						t.Fatal("cleared a new manager's policy", s.observed)
					}
				case "legacy-alias":
					if s.live.Flags&proxyTypeProxy != 0 || s.live.Server != initial.Server || !s.blocked {
						t.Fatal("lost or re-enabled an unverified alias", s.live)
					}
				default:
					if s.live != initial || len(s.observed) != 1 {
						t.Fatal("did not restore the exact original", s.observed)
					}
				}
			}
		})
	}
}

func TestPropertyHandoffAcrossShutdown(t *testing.T) {
	mockProxyIO(t)
	for _, kind := range []string{"post-write", "withdrawn", "interrupted"} {
		for _, replacement := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s-%v", kind, replacement), func(t *testing.T) {
				s := journal()
				l := ProxyLease{owner: "fixture"}
				other := proxyState{3, "third.invalid:99"}
				if kind == "post-write" {
					s.afterSet = func() { s.live = other; s.afterSet = nil }
				}
				err := l.change(s, sessionEP, true)
				switch kind {
				case "post-write":
					if !errors.Is(err, ErrProxyYielded) {
						t.Fatal(err)
					}
				case "withdrawn":
					if err != nil || l.relinquish(s, sessionEP) != nil {
						t.Fatal("withdraw")
					}
				case "interrupted":
					if err != nil {
						t.Fatal(err)
					}
					s.live = other
					n := 0
					s.onRead = func() {
						n++
						if n == 2 {
							s.live = proxyState{3, sessionEP}
						}
					}
					if err = l.change(s, "", false); err == nil {
						t.Fatal("missing conflict")
					}
					s.onRead = nil
				}
				if s.saved == nil || !s.saved.Withdrawn {
					t.Fatal("cleanup authority lost or stale permission retained")
				}
				b, _ := json.Marshal(s.saved)
				reloadReceipt(t, s, b)
				s.live = proxyState{3, sessionEP}
				if replacement {
					s.start[sessionEP]++
				} else if kind != "withdrawn" {
					s.pids[sessionEP], s.start[sessionEP] = 0, 0
				}
				s.observed = nil
				if err := (&ProxyLease{owner: "fixture"}).change(s, "", false); err != nil {
					t.Fatal(err)
				}
				want := proxyState{1, ""}
				if replacement {
					want = proxyState{3, sessionEP}
				}
				if s.saved != nil || s.live != want || !s.blocked || replacement && len(s.observed) != 0 {
					t.Fatal("unsafe cleanup", s.live, s.observed)
				}
			})
		}
	}
}

type flagsOnlyStore struct{ *journalStore }

func (s *flagsOnlyStore) set(w proxyWrite) error { s.live.Flags = w.to.Flags; return errProbe }

func TestPropertyUncertainEnable(t *testing.T) {
	mockProxyIO(t)
	for _, restart := range []bool{false, true} {
		s := &flagsOnlyStore{journal()}
		s.live = proxyState{1, priorEP}
		l := ProxyLease{owner: "fixture"}
		if err := l.change(s, sessionEP, true); !errors.Is(err, errProbe) {
			t.Fatal(err)
		}
		if restart {
			l = ProxyLease{}
		}
		err := l.change(s, "", false)
		warning, ok := any(&l).(interface{ ReviewMessage() string })
		if !s.blocked || s.live != (proxyState{3, priorEP}) || s.saved != nil || !ok || warning.ReviewMessage() == "" || restart != (err == nil) {
			t.Error("ambiguous enable not reported, or foreign setting changed", err)
		}
	}
}

func TestPropertyUnchangedProxySpelling(t *testing.T) {
	for _, sep := range []string{";", "   ", " ; ", "\t"} {
		a, b := "http = corp.invalid:80", "https = corp.invalid:443"
		s := proxyState{11, a + sep + "socks = 127.0.0.1:17891" + sep + b}
		got := filterLoopbackProxy(s, nil, func(string, int) bool { return false })
		if got != (proxyState{11, a + sep + b}) {
			t.Error("unrelated entries changed", got)
		}
	}
}

type admissionStore struct {
	*journalStore
	deny bool
}

func (s *admissionStore) claimPolicy() (proxyState, [32]byte, error) {
	if s.deny {
		return proxyState{}, [32]byte{}, ErrProxyYielded
	}
	return s.snapshotPolicy()
}
func (s *admissionStore) set(w proxyWrite) error {
	s.deny = true
	if err := w.check(s, func() (bool, error) { return false, nil }); err != nil {
		return err
	}
	return s.journalStore.set(w)
}
func TestPropertyBypassDuringClaim(t *testing.T) {
	mockProxyIO(t)
	for _, early := range []bool{false, true} {
		for _, manual := range []bool{false, true} {
			s := &admissionStore{journal(), early}
			s.live = proxyState{1, ""}
			var consent *ProxyConsent
			if manual {
				consent = captureProxyConsent(s)
			}
			spawn := 0
			start := func(string) (guardProcess, error) { spawn++; return guardProcess{done: make(chan struct{})}, nil }
			l := ProxyLease{}
			err := l.applyWatched(s, &proxyGuard{}, start, sessionEP, consent, nil)
			if !errors.Is(err, ErrProxyYielded) || s.saved != nil || s.writes != 0 || !s.blocked || (spawn == 0) != early {
				t.Fatal("bypass timing", early, manual, spawn, s.writes, err)
			}
		}
	}
}
