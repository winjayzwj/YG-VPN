package main

import (
	"context"
	"strings"
	"sync"
	"time"
)

type meter struct{ owner, id string }
type trafficDelta struct{ rx, tx uint64 }
type trafficQueue struct {
	mu      sync.Mutex
	pending map[meter]trafficDelta
}

func (q *trafficQueue) add(owner, id string, rx, tx int64) {
	if owner == "" || !strings.HasPrefix(id, "node:") || rx < 0 || tx < 0 || rx+tx == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.pending == nil {
		q.pending = make(map[meter]trafficDelta)
	}
	k := meter{owner, id}
	v := q.pending[k]
	v.rx += uint64(rx)
	v.tx += uint64(tx)
	q.pending[k] = v
}

func (d *desktop) flush(ctx context.Context) {
	d.usage.mu.Lock()
	batch := d.usage.pending
	d.usage.pending = nil
	d.usage.mu.Unlock()
	for k, v := range batch {
		if err := d.account.ReportTrafficFor(ctx, k.owner, k.id, v.rx, v.tx); err != nil {
			// The server has no idempotency key. Replaying an ambiguous response could double-bill.
			d.notify("节点流量上报未确认", err)
		}
	}
}

func (d *desktop) maintain(ctx context.Context) {
	syncAccount := func() {
		if d.account.BillingIdentity() != "" {
			_ = d.account.Sync(ctx)
		}
	}
	d.mu.Lock()
	auto := d.lib.AutoSyncOnLaunch
	d.mu.Unlock()
	if auto {
		syncAccount()
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.flush(ctx)
			syncAccount()
		}
	}
}

// Retain manual disconnects and let Windows re-establish networking after wake.
func (d *desktop) monitorConnection(ctx context.Context, resume bool) {
	d.mu.Lock()
	if resume && d.lib.Selected != "" {
		d.wantConnection = true
		d.notify("启动连接", d.start(d.lib))
	}
	d.mu.Unlock()
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	delay := 5 * time.Second
	var retryAt time.Time
	lastTick := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		d.mu.Lock()
		if ctx.Err() != nil {
			d.mu.Unlock()
			return
		}
		now := time.Now()
		st := d.engine.Status()
		if d.fallbackID != "" {
			if !d.wantConnection || st.LatencyMS > 0 || st.ExitIP != "" {
				d.fallbackID = ""
			} else if !now.Before(d.switchDeadline) {
				id := d.fallbackID
				d.fallbackID = ""
				next := d.lib
				next.Selected = id
				if _, err := d.raw(next, id); err == nil {
					if err = d.start(next); err == nil {
						// Keep the recovered working line active even if persistence fails;
						// never restart the failed new line.
						err = d.persist(d.libPath, next)
						d.lib = next
					}
					if err != nil {
						d.notify("恢复上条线路失败", err)
					} else if d.tray != nil {
						_ = d.tray.Notify("已恢复上条线路", "新线路在 75 秒内未通过连接探测")
					}
				}
			}
		}
		woke := now.Sub(lastTick) > 45*time.Second
		lastTick = now
		if !d.lib.AutoReconnect || !d.wantConnection || d.lib.Selected == "" || st.Running && !woke {
			delay = 5 * time.Second
			retryAt = time.Time{}
		} else if retryAt.IsZero() {
			retryAt = now.Add(delay)
			if woke && st.Running {
				if err := d.engine.Stop(); err != nil {
					d.notify("唤醒后恢复连接", err)
				}
			}
		} else if !now.Before(retryAt) {
			if err := d.start(d.lib); err != nil {
				delay = min(60*time.Second, delay*2)
				retryAt = now.Add(delay)
			} else {
				retryAt = time.Time{}
				delay = 5 * time.Second
			}
		}
		d.refreshTray()
		d.mu.Unlock()
	}
}
