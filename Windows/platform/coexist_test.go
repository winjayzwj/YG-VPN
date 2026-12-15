package platform

import (
	"errors"
	"fmt"
	"testing"
)

func TestMissingListenerNeverLeases(t *testing.T) {
	mockProxyIO(t)
	for _, server := range []string{priorEP, "http=" + priorEP + ";https=proxy.invalid:8118", "localhost:17891", "[::1]:17891", "http://127.0.0.1:17891", "[::ffff:127.0.0.1]:17891"} {
		t.Run(server, func(t *testing.T) {
			var lease ProxyLease
			orig := proxyState{11, server}
			store := &idStore{pids: map[string]uint32{sessionEP: 10}, start: map[string]uint64{sessionEP: 101}}
			store.live = orig
			err := lease.change(store, sessionEP, true, 17890)
			if !errors.Is(err, ErrProxyYielded) || store.writes != 0 || store.saved != nil || store.live != orig {
				t.Fatalf("unconfirmed baseline was overwritten: writes=%d err=%v", store.writes, err)
			}
			store.pids[priorEP], store.start[priorEP] = 20, 301
			if err = lease.change(store, "", false); err != nil || store.writes != 0 || store.live != orig {
				t.Fatal("later listener must not trigger a write")
			}
		})
	}
}

func TestPriorSwapDuringJournal(t *testing.T) {
	mockProxyIO(t)
	var lease ProxyLease
	store := &idStore{pids: map[string]uint32{sessionEP: 10, priorEP: 20}, start: map[string]uint64{sessionEP: 101, priorEP: 201}}
	orig := proxyState{11, priorEP}
	store.live = orig
	store.onRead = func() {
		if store.saved != nil {
			store.start[priorEP] = 302
		}
	}
	err := lease.change(store, sessionEP, true, 17890)
	if err == nil || store.writes != 0 || store.live != orig || store.saved != nil {
		t.Fatal("explicit intent followed replacement PID during receipt flush")
	}
}

func TestConsentBoundToOriginalOwner(t *testing.T) {
	mockProxyIO(t)
	for _, fault := range []string{"missing", "restarted", "switch", "during guard", "valid"} {
		t.Run(fault, func(t *testing.T) {
			s := &idStore{pids: map[string]uint32{sessionEP: 10, priorEP: 20}, start: map[string]uint64{sessionEP: 101, priorEP: 201}}
			s.live = proxyState{11, priorEP}
			if fault == "missing" {
				s.pids[priorEP], s.start[priorEP] = 0, 0
			}
			approval := captureProxyConsent(s)
			switch fault {
			case "missing", "restarted":
				s.pids[priorEP], s.start[priorEP] = 20, 303
			case "switch":
				s.live.Server = "proxy.invalid:8080"
			}
			original := s.live
			starts := 0
			start := func(owner string) (guardProcess, error) {
				starts++
				if fault == "during guard" {
					s.start[priorEP]++
				}
				return guardProcess{done: make(chan struct{})}, nil
			}
			var lease ProxyLease
			var guard proxyGuard
			err := lease.applyWatched(s, &guard, start, sessionEP, approval, []int{17890})
			if fault == "valid" {
				if err != nil || s.live.Server != sessionEP || s.writes != 1 {
					t.Fatal("valid takeover failed", err)
				}
				if err = lease.change(s, "", false); err != nil || s.live != original || s.writes != 2 {
					t.Fatal("valid prior was lost", err)
				}
				return
			}
			if !errors.Is(err, ErrProxyYielded) || s.live != original || s.writes != 0 || s.saved != nil || (fault != "during guard" && starts != 0) {
				t.Fatal("consent survived change", fault, err, starts)
			}
		})
	}
}
func TestConfiguredPortsAreReservedEvenWithoutListener(t *testing.T) {
	for _, server := range []string{"127.0.0.1:7897", "HTTP=LOCALHOST:7897;https=example.com:443", "[::ffff:127.0.0.1]:7897", "http://127.0.0.1:7897/"} {
		st := proxyState{11, server}
		if p := st.localPorts(); len(p) != 1 || p[0] != 7897 {
			t.Fatal(server, p)
		}
		st.Flags = 1
		if len(st.localPorts()) != 0 {
			t.Fatal("disabled setting blocked a port")
		}
	}
}

func TestLocalhostRequiresOneOwner(t *testing.T) {
	mockProxyIO(t)
	const ipv6 = "[::1]:17891"
	s := &idStore{pids: map[string]uint32{priorEP: 20, ipv6: 21}, start: map[string]uint64{priorEP: 201, ipv6: 301}}
	s.live = proxyState{11, "localhost:17891"}
	if captureProxyConsent(s).before != nil {
		t.Fatal("trusted two independent programs as one localhost owner")
	}
	s.pids[ipv6], s.start[ipv6] = 20, 201
	if captureProxyConsent(s).before == nil {
		t.Fatal("rejected same dual-stack owner")
	}
}
func TestRecheckPriorAfterVerifyingOurListener(t *testing.T) {
	mockProxyIO(t)
	l, s := proxyWithIDs(t, priorEP)
	s.onListener = func(ep string) {
		if ep == sessionEP {
			s.start[priorEP]++
			s.onListener = nil
		}
	}
	if err := l.change(s, "", false); err != nil || s.live != (proxyState{9, ""}) || s.saved != nil {
		t.Fatal("restored substituted listener", err)
	}
}
func TestProxyStatusRequiresExclusiveManualMode(t *testing.T) {
	for _, tc := range []struct {
		state             proxyState
		active, uncertain bool
	}{
		{proxyState{3, sessionEP}, true, false},
		{proxyState{11, sessionEP}, false, true},
		{proxyState{7, sessionEP}, false, true},
		{proxyState{1, sessionEP}, false, false},
		{proxyState{3, priorEP}, false, false},
	} {
		active, err := tc.state.active(sessionEP)
		if active != tc.active || (err != nil) != tc.uncertain {
			t.Fatal(tc)
		}
	}
}

type policyStore struct {
	*idStore
	hash [32]byte
}

func (s *policyStore) snapshotPolicy() (proxyState, [32]byte, error) {
	v, e := s.snapshot()
	return v, s.hash, e
}
func TestConsentAlsoBindsPACAndBypass(t *testing.T) {
	mockProxyIO(t)
	for _, phase := range []string{"before launch", "guard startup", "receipt saved", "reconnect"} {
		t.Run(phase, func(t *testing.T) {
			st := &policyStore{idStore: &idStore{pids: map[string]uint32{sessionEP: 10, priorEP: 20}, start: map[string]uint64{sessionEP: 101, priorEP: 201}}}
			st.live = proxyState{11, priorEP}
			st.hash[0] = 1
			consent := captureProxyConsent(st)
			if phase == "before launch" {
				st.hash[0] = 2
			}
			spawn := func(string) (guardProcess, error) {
				if phase == "guard startup" {
					st.hash[0] = 2
				}
				return guardProcess{done: make(chan struct{})}, nil
			}
			if phase == "receipt saved" {
				st.onRead = func() {
					if st.saved != nil {
						st.hash[0] = 2
					}
				}
			}
			var lease ProxyLease
			var guard proxyGuard
			err := lease.applyWatched(st, &guard, spawn, sessionEP, consent, nil)
			if phase == "reconnect" {
				if err != nil || lease.change(st, "", false) != nil {
					t.Fatal("control lease failed")
				}
				st.hash[0] = 2
				st.writes = 0
				err = lease.applyWatched(st, &guard, spawn, sessionEP, nil, nil)
			}
			if !errors.Is(err, ErrProxyYielded) || st.saved != nil || st.writes != 0 || st.live != (proxyState{11, priorEP}) {
				t.Fatal("consent followed a different PAC or bypass list", phase, err)
			}
		})
	}
}

func TestConsentAutomaticGuardRace(t *testing.T) {
	mockProxyIO(t)
	for _, phase := range []string{"disabled server", "PAC only", "return to DIRECT"} {
		t.Run(phase, func(t *testing.T) {
			st := &policyStore{idStore: &idStore{pids: map[string]uint32{sessionEP: 10}, start: map[string]uint64{sessionEP: 101}}}
			st.live = proxyState{1, "127.0.0.1:9876"}
			var g proxyGuard
			var l ProxyLease
			arm := func(string) (guardProcess, error) {
				switch phase {
				case "disabled server":
					st.live.Server = "127.0.0.1:8118"
				case "PAC only":
					st.hash[0] = 4
				default:
					st.live.Server = ""
				}
				return guardProcess{done: make(chan struct{})}, nil
			}
			err := l.applyWatched(st, &g, arm, sessionEP, nil, nil)
			if !errors.Is(err, ErrProxyYielded) || st.writes != 0 || st.saved != nil {
				t.Fatalf("clobbered change during automatic start: %v writes=%d", err, st.writes)
			}
		})
	}
}
func TestConsentFinalListenerCheckRace(t *testing.T) {
	mockProxyIO(t)
	var l ProxyLease
	s := &idStore{pids: map[string]uint32{sessionEP: 10}, start: map[string]uint64{sessionEP: 101}}
	s.live = proxyState{1, ""}
	other := proxyState{3, "127.0.0.1:18888"}
	s.onListener = func(ep string) {
		if s.writes == 1 && ep == sessionEP {
			s.live = other
		}
	}
	err := l.change(s, sessionEP, true)
	if err == nil || s.writes != 1 || s.live != other || s.saved != nil {
		t.Fatal("reported ownership after another manager won", err)
	}
}
func TestConsentReplacementDuringFinalPriorCheck(t *testing.T) {
	mockProxyIO(t)
	l, s := proxyWithIDs(t, priorEP)
	calls := 0
	s.onListener = func(ep string) {
		if ep == priorEP {
			calls++
			if calls == 2 {
				s.start[sessionEP]++
			}
		}
	}
	if err := l.change(s, "", false); err != nil || s.writes != 0 || s.live.Server != sessionEP || s.saved != nil {
		t.Fatal("overwrote a replacement during restore", err)
	}
}

func TestPropertyProxyListSeparators(t *testing.T) {
	mockProxyIO(t)
	const remote = "https=corp.invalid:8443"
	for _, separator := range []string{" ", "\t", " ; ", ";", "\r\n", "  ;\t"} {
		for _, host := range []string{"localhost", "LOCALHOST.", "127.0.0.1", "[::ffff:127.0.0.1]"} {
			for _, port := range []int{1, 7897, 65535} {
				local := fmt.Sprintf("http = %s:%d", host, port)
				for _, server := range []string{local + separator + remote, remote + separator + local} {
					state := proxyState{11, server}
					if p := state.localPorts(); len(p) != 1 || p[0] != port {
						t.Fatal("missed reserved port", server)
					}
					for _, alive := range []bool{false, true} {
						want := state
						if !alive {
							want.Server = remote
						}
						got := filterLoopbackProxy(state, nil, func(string, int) bool { return alive })
						if got != want {
							t.Fatalf("restore %q with live=%t: %+v", server, alive, got)
						}
					}
				}
			}
		}
	}
}

func TestPriorOwnerChangedAtLastCheck(t *testing.T) {
	mockProxyIO(t)
	for _, other := range []bool{false, true} {
		l, s := proxyWithIDs(t, priorEP)
		calls := 0
		s.onListener = func(ep string) {
			if ep == sessionEP {
				calls++
				if calls == 2 {
					s.start[priorEP]++
				}
			}
			if other && ep == priorEP && calls >= 2 {
				s.live = proxyState{11, "other.invalid:80"}
			}
		}
		if err := l.change(s, "", false); err != nil {
			t.Fatal(err)
		}
		want := proxyState{9, ""}
		if other {
			want = proxyState{11, "other.invalid:80"}
		}
		if s.live != want || s.saved != nil || !l.yielded {
			t.Errorf("other=%v, restored unverified endpoint: %+v", other, s.live)
		}
	}
}
func TestStartupDisablesUnattendedReclaim(t *testing.T) {
	mockProxyIO(t)
	_, s := proxyWithIDs(t, priorEP)
	s.live = proxyState{1, sessionEP}
	var lease ProxyLease
	if err := lease.change(s, "", false); err != nil || s.saved != nil {
		t.Fatal("stale receipt", err)
	}
	if !errors.Is(lease.change(s, sessionEP, false), ErrProxyYielded) || s.writes != 0 {
		t.Fatal("re-enabled disabled proxy after recovery")
	}
}

func TestPropertyBrowserProxyAddress(t *testing.T) {
	mockProxyIO(t)
	for _, host := range []string{"127.1", "127.0.1", "0177.01", "0x7F.0x1", "0x7f000001", "2130706433", "%31%32%37.1", "１２７。１", "%EF%BC%91%EF%BC%92%EF%BC%97%E3%80%82%EF%BC%91", "127.1.", "test.localhost"} {
		for _, replaced := range []bool{false, true} {
			s := raceFixture().persistentProxy
			s.live = proxyState{11, "http=" + host + ":17891"}
			original := s.live
			if ports := original.localPorts(); len(ports) != 1 || ports[0] != 17891 {
				t.Fatal("missed port", host)
			}
			l := ProxyLease{owner: "test"}
			if err := l.change(s, sessionEP, true); err != nil {
				t.Fatal(host, err)
			}
			if replaced {
				s.start[priorEP]++
			}
			want := original
			if replaced {
				want = withoutManualProxy(original)
			}
			if err := l.change(s, "", false); err != nil || s.live != want {
				t.Fatal("listener identity", host, replaced, s.live, err)
			}
			s.live = original
			delete(s.pids, priorEP)
			delete(s.start, priorEP)
			if captureProxyConsent(s).before != nil {
				t.Fatal("took over an idle listener", host)
			}
		}
	}
	for raw, port := range map[string]int{"127.1": 80, "socks=localhost": 1080, "https://0177.1": 443, "socks5://127.1": 1080, "socks=localhost:": 1080, "http=127.1:80,other.invalid:8888": 80} {
		s := raceFixture().persistentProxy
		s.live = proxyState{3, raw}
		if ports := s.live.localPorts(); len(ports) != 1 || ports[0] != port || captureProxyConsent(s).before != nil {
			t.Fatal("unsafe implicit port", raw, ports)
		}
	}
	for _, host := range []string{"127.2", "0x80000001", "127.1.invalid", "localhost.invalid", "127..1", "127.0.0.256", "127.0.0.08", "127.0.65536", "127.0.0.0.1", "0x7f.0_1", "0o177.1", "[::1]"} {
		if ports := (proxyState{3, host + ":7897"}).localPorts(); len(ports) != 0 {
			t.Fatal("wrong IPv4 reservation", host, ports)
		}
	}
}

func TestPropertyProxyWebBypass(t *testing.T) {
	for raw, want := range map[string]int{"**": skipWeb, "*.*": skipWeb, "*:80;*:443": skipWeb, "http://**": skipHTTP, "https://**": skipHTTPS, "*:443": skipHTTPS, "*:80": skipHTTP, "*.test": 0, "http://*:*": 0, "*:*": 0} {
		if webBypass(raw) != want {
			t.Fatal("unexpected protocol scope", raw)
		}
	}
	rules := []string{"*", "http://*", "HTTPS://*", "<local>", "*.internal", "*.example.org", "https://*:8443", "127.0.0.1"}
	for mask := range 256 {
		var list string
		for i, rule := range rules {
			if mask&(1<<i) != 0 {
				list += []string{", ", "; "}[i%2] + rule
			}
		}
		expected := (mask >> 1) & 3
		if mask&1 != 0 {
			expected = skipWeb
		}
		if webBypass(list) != expected {
			t.Fatalf("incorrect bypass decision %q", list)
		}
	}
}
