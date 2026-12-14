package platform

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestListenerTable(t *testing.T) {
	for _, endpoint := range []string{sessionEP, "[::1]:17890"} {
		ep := netip.MustParseAddrPort(endpoint)
		rowSize, state, addr, port := 24, 0, 4, 8
		if ep.Addr().Is6() {
			rowSize, state, addr, port = 56, 48, 0, 20
		}
		b := make([]byte, 4+2*rowSize)
		binary.LittleEndian.PutUint32(b, 1)
		row := b[4:]
		copy(row[addr:], ep.Addr().AsSlice())
		binary.LittleEndian.PutUint32(row[state:], 2)
		binary.BigEndian.PutUint16(row[port:], ep.Port())
		binary.LittleEndian.PutUint32(row[rowSize-4:], 123)
		if pid, err := proxyListenerPID(b, ep); err != nil || pid != 123 {
			t.Fatal("missed listener", pid, err)
		}
		if _, err := proxyListenerPID(b[:rowSize], ep); err == nil {
			t.Fatal("accepted truncated table")
		}
		binary.LittleEndian.PutUint32(b, 2)
		copy(row[rowSize:], row[:rowSize])
		clear(row[rowSize+addr : rowSize+addr+ep.Addr().BitLen()/8])
		binary.LittleEndian.PutUint32(row[2*rowSize-4:], 124)
		if _, err := proxyListenerPID(b, ep); err == nil {
			t.Fatal("accepted conflicting wildcard")
		}
	}
}

func TestGuardHandshake(t *testing.T) {
	const owner = "0123456789abcdef0123456789abcdef"
	for _, mode := range []string{"ready", "invalid owner", "no ack", "bad ack", "timeout", "early exit"} {
		t.Run(mode, func(t *testing.T) {
			var ack bytes.Buffer
			key := owner
			if mode == "invalid owner" {
				key = strings.Repeat("X", 32)
			}
			id, err := acknowledgeGuard(strings.NewReader(key), &ack)
			if mode == "invalid owner" {
				if err == nil || ack.Len() != 0 {
					t.Fatal("accepted invalid owner")
				}
				return
			}
			if err != nil || id != owner {
				t.Fatal("invalid handshake")
			}
			done := make(chan struct{})
			var in io.Reader = &ack
			timeout := time.Second
			switch mode {
			case "no ack":
				ack.Reset()
			case "bad ack":
				in = strings.NewReader("X")
			case "timeout":
				r, w := io.Pipe()
				defer r.Close()
				defer w.Close()
				in = r
				timeout = time.Millisecond
			case "early exit":
				close(done)
			}
			if err := waitGuardReady(in, done, timeout); (err == nil) != (mode == "ready") {
				t.Fatalf("handshake result: %v", err)
			}
		})
	}
}

func TestGuardRecovery(t *testing.T) {
	mockProxyIO(t)
	for _, mode := range []string{"clean", "foreign", "missing", "different endpoint", "third party", "disabled", "new listener", "no listener", "read failure", "start failure", "PAC still active"} {
		t.Run(mode, func(t *testing.T) {
			_, s := proxyWithIDs(t, priorEP)
			var watch proxyGuard
			starts := 0
			var done chan struct{}
			start := func(owner string) (guardProcess, error) {
				starts++
				if starts > 1 && owner != s.saved.Owner {
					t.Fatal("rotated owner")
				}
				if starts > 1 && mode == "start failure" {
					return guardProcess{}, errProbe
				}
				done = make(chan struct{})
				return guardProcess{done: done}, nil
			}
			owner, err := watch.ensure(start, true)
			if err != nil || owner == "" {
				t.Fatal("start failed")
			}
			s.saved.Owner = owner
			close(done)
			old := watch.channel()
			select {
			case <-old:
			default:
				t.Fatal("exit missed")
			}
			ep := sessionEP
			switch mode {
			case "foreign":
				s.saved.Owner = "other"
			case "missing":
				s.saved = nil
			case "different endpoint":
				ep = priorEP
			case "third party":
				s.live.Server = priorEP
			case "disabled":
				s.live.Flags = 1
			case "new listener":
				s.start[sessionEP]++
			case "no listener":
				s.pids[sessionEP], s.start[sessionEP] = 0, 0
			case "read failure":
				s.fault = sessionEP
			case "PAC still active":
				s.live.Flags = 11
			}
			saved, live := s.saved, s.live
			err = watch.recover(s, ep, start)
			switch mode {
			case "clean", "PAC still active":
				if err != nil || watch.channel() == old || starts != 2 {
					t.Fatal("no valid recovery", err)
				}
				if err = watch.recover(s, ep, start); err != nil || starts != 2 {
					t.Fatal("duplicate recovery")
				}
				close(done)
				if err = watch.recover(s, ep, start); err == nil || starts != 2 {
					t.Fatal("restart loop")
				}
				if _, err = watch.ensure(start, false); err == nil || starts != 2 {
					t.Fatal("auto reconnect reset retry limit")
				}
			case "start failure":
				if !errors.Is(err, errProbe) || starts != 2 {
					t.Fatal("restart failure lost", err)
				}
				if err = watch.recover(s, ep, start); err == nil || starts != 2 {
					t.Fatal("retry storm")
				}
			case "read failure", "no listener", "missing":
				if err == nil || errors.Is(err, ErrProxyYielded) || starts != 1 {
					t.Fatal("unsafe session not signaled", err)
				}
			default:
				if !errors.Is(err, ErrProxyYielded) || starts != 1 {
					t.Fatal("rearmed someone else's session", err)
				}
			}
			if s.writes != 0 || s.saved != saved || s.live != live {
				t.Fatal("recovery changed configuration")
			}
		})
	}
}

func TestGuardOwnerIsolation(t *testing.T) {
	mockProxyIO(t)
	l, s := proxyWithIDs(t, priorEP)
	l.owner = "later"
	s.saved.Owner = "earlier"
	for _, endpoint := range []string{"", sessionEP} {
		err := l.change(s, endpoint, true)
		if (endpoint == "" && err != nil) || (endpoint != "" && !errors.Is(err, ErrProxyYielded)) || s.writes != 0 || s.saved == nil || s.saved.Owner != "earlier" {
			t.Fatal("foreign receipt modified")
		}
	}
}

func TestGuardExplicitRetry(t *testing.T) {
	var g proxyGuard
	var done chan struct{}
	start := func(string) (guardProcess, error) {
		done = make(chan struct{})
		return guardProcess{done: done}, nil
	}
	for _, explicit := range []bool{true, false, true, false} {
		if _, err := g.ensure(start, explicit); err != nil {
			t.Fatal("explicit connection did not get fresh recovery budget", err)
		}
		close(done)
	}
}

func TestGuardTakeoverDuringHandshake(t *testing.T) {
	mockProxyIO(t)
	_, s := proxyWithIDs(t, priorEP)
	var g proxyGuard
	done := make(chan struct{})
	close(done)
	g.owner, s.saved.Owner = "one", "one"
	g.done = done
	aborted := false
	start := func(string) (guardProcess, error) {
		s.live.Server = priorEP
		return guardProcess{done: make(chan struct{}), abort: func() { aborted = true }}, nil
	}
	if err := g.recover(s, sessionEP, start); !errors.Is(err, ErrProxyYielded) || g.channel() != done || !aborted || s.writes != 0 || s.saved == nil {
		t.Fatalf("armed after session changed: %v", err)
	}
}

func TestAutomaticApplyLeavesForeignProxyAndGuardAlone(t *testing.T) {
	mockProxyIO(t)
	var g proxyGuard
	var l ProxyLease
	store := &ownershipStore{}
	store.live = proxyState{3, priorEP}
	starts := 0
	spawn := func(string) (guardProcess, error) { starts++; return guardProcess{}, errProbe }
	if err := l.applyWatched(store, &g, spawn, sessionEP, nil, nil); !errors.Is(err, ErrProxyYielded) || starts != 0 || store.writes != 0 || store.saved != nil {
		t.Fatalf("foreign state changed: %v", err)
	}
	store.live = proxyState{1, ""}
	if err := l.applyWatched(store, &g, spawn, sessionEP, nil, nil); !errors.Is(err, ErrProxyYielded) || starts != 0 {
		t.Fatal("forgetting an observed handoff")
	}
	if err := l.applyWatched(store, &g, spawn, sessionEP, captureProxyConsent(store), nil); !errors.Is(err, errProbe) || starts != 1 || store.writes != 0 {
		t.Fatal("unexpected write without a guard")
	}
}
