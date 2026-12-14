package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestShutdownStopsOnceBeforeDrain(t *testing.T) {
	for _, fatal := range []error{nil, errors.New("listener failed")} {
		d := &desktop{}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		failure := errors.New("stop failed")
		var calls atomic.Int32
		block := make(chan struct{})
		entered := make(chan struct{}, 8)
		s := shutdown{closing: &d.closing, cancel: cancel, stopped: make(chan struct{}), stop: func(resume bool) error {
			calls.Add(1)
			if !d.closing.Load() || ctx.Err() == nil || resume != (fatal == nil) {
				t.Error("shutdown order or resume intent")
			}
			entered <- struct{}{}
			<-block
			return failure
		}}
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() { defer wg.Done(); s.begin(fatal) }()
		}
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("stop not started")
		}
		returned := make(chan struct{})
		go func() { wg.Wait(); close(returned) }()
		select {
		case <-returned:
		case <-time.After(time.Second):
			t.Fatal("caller waiting on engine")
		}
		select {
		case <-s.stopped:
			t.Fatal("premature acknowledgement")
		default:
		}
		deadline, done := context.WithTimeout(context.Background(), 10*time.Millisecond)
		defer done()
		if !errors.Is(s.wait(deadline, func() { t.Error("premature drain") }), context.DeadlineExceeded) {
			t.Fatal("stop wait unbounded")
		}
		close(block)
		select {
		case <-s.stopped:
		case <-time.After(time.Second):
			t.Fatal("missing acknowledgement")
		}
		drain := make(chan struct{})
		defer close(drain)
		deadline, done = context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer done()
		err := s.wait(deadline, func() { <-drain })
		if !errors.Is(err, failure) || !errors.Is(err, context.DeadlineExceeded) || fatal != nil && !errors.Is(err, fatal) || calls.Load() != 1 {
			t.Fatalf("calls %d, err %v", calls.Load(), err)
		}
	}
}

func TestShutdownLateCallbacks(t *testing.T) {
	d := &desktop{networkChanged: make(chan struct{}, 1)}
	d.lib.Settings.TunEnabled = true
	calls := 0
	a := d.trayActions(func() { calls++ }, func() error { calls++; d.closing.Store(true); return nil })
	a.Suspend()
	if !d.suspended.Load() || len(d.networkChanged) != 1 {
		t.Fatal("missing suspend")
	}
	<-d.networkChanged
	d.signalNetwork()
	if len(d.networkChanged) != 0 {
		t.Fatal("forwarded while asleep")
	}
	a.Resume()
	if d.suspended.Load() || len(d.networkChanged) != 1 {
		t.Fatal("missing wake")
	}
	<-d.networkChanged
	a.Connect() // A late elevation must not reach the nil engine.
	a.Connect()
	a.Disconnect()
	a.Show()
	a.Suspend()
	a.Resume()
	d.signalNetwork()
	if calls != 1 || len(d.networkChanged) != 0 || d.suspended.Load() {
		t.Fatalf("late actions, calls %d", calls)
	}
	handler := d.whileRunning(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("request reached handler") }))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("POST", "/api/connect", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal(w.Code)
	}
}

func TestShutdownRejectsQueuedConnect(t *testing.T) {
	d := &desktop{}
	a := d.trayActions(nil, nil)
	d.closing.Store(true)
	d.mu.Lock() // the engine is still tearing down
	defer d.mu.Unlock()
	done := make(chan struct{})
	go func() { defer close(done); a.Connect() }()
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("late connect waited for engine teardown")
	}
}
