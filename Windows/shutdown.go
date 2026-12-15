package main

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"

	"ygvpn/windows/platform"
)

type shutdown struct {
	closing *atomic.Bool
	cancel  context.CancelFunc
	stop    func(bool) error
	stopped chan struct{}
	err     error // Read only after stopped closes.
}

// Publish the gate on the caller's thread, including the tray window thread.
func (s *shutdown) begin(cause error) {
	if !s.closing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		s.cancel()
		s.err = errors.Join(cause, s.stop(cause == nil))
		close(s.stopped)
	}()
}

func (s *shutdown) wait(ctx context.Context, drain func()) error {
	select {
	case <-s.stopped:
	case <-ctx.Done():
		return ctx.Err()
	}
	drained := make(chan struct{})
	go func() { defer close(drained); drain() }()
	select {
	case <-drained:
		return s.err
	case <-ctx.Done():
		return errors.Join(s.err, ctx.Err())
	}
}

func (d *desktop) stopConnection(clean bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	resume := clean && d.wantConnection && d.engine.Status().Running
	d.wantConnection = false
	d.fallbackID = ""
	if err := d.engine.Stop(); err != nil || !resume {
		return err
	}
	next := d.lib
	next.Resume = true
	return d.apply(next, false)
}

func (d *desktop) whileRunning(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d.closing.Load() {
			http.Error(w, "客户端正在退出", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (d *desktop) signalNetwork() {
	if !d.suspended.Load() {
		d.signalPath()
	}
}

func (d *desktop) signalPath() {
	if d.closing.Load() {
		return
	}
	select {
	case d.networkChanged <- struct{}{}:
	default:
	}
}

func (d *desktop) guardAction(action func()) func() {
	return func() {
		if !d.closing.Load() {
			action()
		}
	}
}

func (d *desktop) trayActions(show func(), elevate func() error) platform.TrayActions {
	power := func(sleep bool) {
		d.suspended.Store(sleep)
		if d.engine != nil {
			d.engine.MarkNetworkEvent()
		}
		d.powerChanged.Store(true)
		d.signalPath()
	}
	return platform.TrayActions{
		Quit:       d.quit,
		Show:       d.guardAction(show),
		Suspend:    d.guardAction(func() { power(true) }),
		Resume:     d.guardAction(func() { power(false) }),
		Disconnect: d.guardAction(func() { d.notify("断开失败", d.connect(false)) }),
		Connect: d.guardAction(func() {
			d.mu.Lock()
			tun := d.lib.Settings.TunEnabled
			d.mu.Unlock()
			if tun && !d.closing.Load() {
				if err := elevate(); err != nil {
					d.notify("TUN 授权失败", err)
					return
				}
			}
			// UAC may complete after an exit request.
			if !d.closing.Load() {
				d.notify("连接失败", d.connect(true))
			}
		}),
	}
}
