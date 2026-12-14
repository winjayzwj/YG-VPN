package platform

import (
	"testing"
	"time"
)

func TestSessionMessages(t *testing.T) {
	stopped := make(chan struct{})
	requested := make(chan struct{}, 3)
	var suspend, wake int
	a := TrayActions{Quit: func() { requested <- struct{}{} }, Stopped: stopped, Suspend: func() { suspend++ }, Resume: func() { wake++ }}
	send := func(msg uint32, w uintptr) uintptr { return a.sessionMessage(msg, w, time.Second) }
	if send(0x11, 0) != 1 || send(0x16, 0) != 0 || len(requested) != 0 {
		t.Fatal("query or aborted logoff quit")
	}
	for _, w := range []uintptr{4, 4, 18, 7, 4, 7, 6} {
		if send(0x218, w) != 1 {
			t.Fatal("power not acknowledged")
		}
	}
	if suspend != 2 || wake != 3 {
		t.Fatalf("suspend=%d wake=%d", suspend, wake)
	}
	returned := make(chan struct{})
	go func() { send(0x16, 1); close(returned) }()
	select {
	case <-requested:
	case <-time.After(time.Second):
		t.Fatal("no quit")
	}
	select {
	case <-returned:
		t.Fatal("did not wait for stop")
	case <-time.After(10 * time.Millisecond):
	}
	close(stopped)
	select {
	case <-returned:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("blocked after stop")
	}
	send(0x10, 0)
	if len(requested) != 1 {
		t.Fatal("WM_CLOSE did not request shutdown")
	}
}

func TestSessionLostAcknowledgement(t *testing.T) {
	a := TrayActions{Quit: func() {}, Stopped: make(chan struct{})}
	returned := make(chan struct{})
	go func() { a.sessionMessage(0x16, 1, 10*time.Millisecond); close(returned) }()
	select {
	case <-returned:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("window hung")
	}
}
