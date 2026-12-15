package main

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"ygvpn/windows/engine"
	"ygvpn/windows/platform"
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

type reconnectPlan struct {
	selected          string
	retryAt, verified time.Time
	delay             time.Duration
	attempts          [3]time.Time
}

// Reserve a slot only for an actual restart. Short successes must not
// turn a flapping link into an unbounded restart loop.
func (p *reconnectPlan) reserve(now time.Time) bool {
	if !p.attempts[0].IsZero() && now.Sub(p.attempts[0]) < 5*time.Minute {
		return false
	}
	p.attempts = [3]time.Time{p.attempts[1], p.attempts[2], now}
	return true
}

// A new selection invalidates old health evidence, not the monitor's
// rolling budget for automatic repairs, crash restarts and TUN rebinds.
func (p *reconnectPlan) reset(selected string) {
	*p = reconnectPlan{selected: selected, delay: 5 * time.Second, attempts: p.attempts}
}

func (p *reconnectPlan) due(now time.Time, st engine.Status, selected string, enabled bool) bool {
	if !enabled || selected == "" {
		p.reset("")
		return false
	}
	if selected != p.selected {
		p.reset(selected)
	}
	if st.Running {
		return p.repairDue(now, st)
	}
	p.verified = time.Time{}
	if p.retryAt.IsZero() {
		p.retryAt = now.Add(p.delay)
	}
	if now.Before(p.retryAt) || !p.reserve(now) {
		return false
	}
	p.retryAt = time.Time{}
	p.delay = min(60*time.Second, p.delay*2)
	return true
}

func (p *reconnectPlan) repairDue(now time.Time, st engine.Status) bool {
	if st.ExitVerified {
		p.retryAt = time.Time{}
		p.verified = st.StartedAt
		p.delay = 5 * time.Second
	}
	if st.Health != engine.HealthUnreachable || p.verified.IsZero() || !p.verified.Equal(st.StartedAt) || now.Before(p.retryAt) || !p.reserve(now) {
		return false
	}
	p.verified = time.Time{}
	p.retryAt = time.Time{}
	return true
}

// A failed preflight may leave the old, verified-but-broken session
// running. Retry only that session, observing both backoff and the cap.
func (p *reconnectPlan) failedStart(now time.Time, st engine.Status) {
	p.retryAt = now.Add(p.delay)
	if st.Running && st.Health == engine.HealthUnreachable && !st.StartedAt.IsZero() && !st.LastVerifiedAt.Before(st.StartedAt) {
		p.verified = st.StartedAt
		p.delay = min(60*time.Second, 2*p.delay)
	}
}

type lostUplink struct {
	session, since time.Time
	confirmed      bool
}

type recoveryMonitor struct {
	paths           platform.NetworkSnapshot
	lost            lostUplink
	plan            reconnectPlan
	path            uint64
	offline, resume bool
	checked, paused time.Time
	readErrors      int
}

func (m *recoveryMonitor) observeUplink(now time.Time, st engine.Status, lost, changed bool) {
	switch {
	case !lost || !st.Running || !st.TUN || st.TUNUplink == 0:
		m.lost = lostUplink{}
	case changed || !m.lost.session.Equal(st.StartedAt):
		m.lost = lostUplink{session: st.StartedAt, since: now}
	default:
		m.lost.confirmed = now.Sub(m.lost.since) >= 3*time.Second
	}
}

func (m *recoveryMonitor) canRebind(now time.Time, st engine.Status, selected string, auto bool) bool {
	if !auto || selected == "" || !st.Running || !st.TUN || !m.lost.confirmed || !st.StartedAt.Equal(m.lost.session) {
		return false
	}
	p := &m.plan
	if p.selected != selected {
		p.reset(selected)
	}
	if now.Before(p.retryAt) || !p.reserve(now) {
		return false
	}
	p.retryAt = now.Add(p.delay)
	return true
}

func (m *recoveryMonitor) network(d *desktop, now time.Time, changed bool, sample func() (bool, bool, error)) {
	sleep := d.suspended.Load()
	// Suspend and resume can coalesce into one notification.
	if d.powerChanged.Swap(false) {
		m.lost = lostUplink{}
		changed = true
	}
	if !changed && !sleep && m.lost.session.IsZero() && !m.checked.IsZero() && now.Sub(m.checked) < 30*time.Second && (m.readErrors == 0 || m.readErrors >= 3) {
		return
	}
	m.checked = now
	if sleep {
		m.offline = true
		m.lost = lostUplink{}
	} else if up, replaced, err := sample(); err == nil {
		m.readErrors = 0
		m.offline = !up
		st := d.engine.Status()
		m.observeUplink(now, st, up && m.paths.NeedsRebind(st.TUNUplink), replaced)
		changed = changed || replaced
	} else if errors.Is(err, platform.ErrUnsupported) {
		m.offline = false
	} else {
		// Retain the last known availability on a transient query error.
		// Retry twice on the monitor tick before returning to the slow poll.
		m.readErrors++
		m.lost.confirmed = false
	}
	// The platform already compares route and address sets. Use an opaque
	// generation so an A -> B -> A handoff cannot reuse A's old result.
	available := !m.offline && m.lost.session.IsZero()
	if changed && available {
		m.path++
		d.engine.SetNetworkPath(strconv.FormatUint(m.path, 10))
	}
	d.engine.SetNetworkAvailable(available)
}

func (d *desktop) monitorConnection(ctx context.Context, resume bool) {
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	changes := d.networkChanged
	m := recoveryMonitor{resume: resume}
	changed := false
	var last time.Time
	for {
		now := time.Now().Round(0)
		if !last.IsZero() && now.Sub(last) > 45*time.Second {
			changed = true
		}
		last = now
		if ctx.Err() != nil || d.closing.Load() {
			return
		}
		m.network(d, now, changed, m.paths.Read)
		d.mu.Lock()
		if ctx.Err() == nil && !d.closing.Load() {
			m.advance(d, time.Now())
		}
		d.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case _, ok := <-changes:
			changed = ok
			if !ok {
				changes = nil
			}
		case <-tick.C:
			changed = false
		}
	}
}

func (m *recoveryMonitor) pauseRecovery(d *desktop, now time.Time) bool {
	if m.offline || d.suspended.Load() || !m.lost.session.IsZero() {
		if m.paused.IsZero() {
			m.paused = now
		}
		return true
	}
	if !m.paused.IsZero() {
		if d.fallbackID != "" {
			// A switch requested while offline gets at most its original 75 seconds.
			d.switchDeadline = d.switchDeadline.Add(now.Sub(m.paused))
			if limit := now.Add(switchWindow); d.switchDeadline.After(limit) {
				d.switchDeadline = limit
			}
		}
		m.paused = time.Time{}
	}
	return false
}

func (m *recoveryMonitor) advance(d *desktop, now time.Time) {
	if !d.wantConnection {
		m.paused = time.Time{}
		m.resume = false
		m.plan.reset("")
		return
	}
	defer d.refreshTray()
	if m.pauseRecovery(d, now) {
		if !m.offline && !d.suspended.Load() && m.canRebind(now, d.engine.Status(), d.lib.Selected, d.lib.AutoReconnect) {
			if d.retryStart(&m.plan, "恢复 TUN 出口失败") {
				m.lost = lostUplink{}
				d.engine.SetNetworkAvailable(true)
			}
		}
		return
	}
	st := d.engine.Status()
	if m.resume {
		m.resume = false
		if !st.Running {
			d.retryStart(&m.plan, "启动连接")
		}
		return
	}
	if d.checkSwitch(now, st) {
		m.plan.reset("")
		return
	}
	if !m.plan.due(now, st, d.lib.Selected, d.lib.AutoReconnect) {
		return
	}
	if st.Running && st.Bridge == "ssh" {
		d.engine.RedialBridge()
		d.engine.NetworkChanged()
		return
	}
	d.retryStart(&m.plan, "恢复连接失败")
}

func (d *desktop) retryStart(plan *reconnectPlan, title string) bool {
	if err := d.start(d.lib); err != nil {
		plan.failedStart(time.Now(), d.engine.Status())
		if errors.Is(err, platform.ErrTUNAuthorization) {
			d.wantConnection = false
			d.fallbackID = ""
		}
		d.notify(title, err)
		return false
	}
	return true
}

// While deciding a switch, no competing repair may restart the new line.
func (d *desktop) checkSwitch(now time.Time, st engine.Status) bool {
	if d.fallbackID == "" {
		return false
	}
	// A direct selection or a group without a unique outbound is not a failed switch.
	if st.ExitVerified || st.Evidence.Reason == "direct_selection" || st.Evidence.Reason == "route_unknown" || (!st.Running && !d.lib.AutoReconnect) {
		d.fallbackID = ""
		return false
	}
	if st.Health == engine.HealthChecking || st.Evidence.Reason == "expired" || st.Evidence.Reason == "route_changed" || now.Before(d.switchDeadline) {
		return st.Running
	}
	return d.restoreLine()
}

func (d *desktop) restoreLine() bool {
	next := d.lib
	next.Selected = d.fallbackID
	d.fallbackID = ""
	if _, err := d.raw(next, next.Selected); err != nil {
		return false
	}
	err := d.start(next)
	if err == nil {
		// Keep the recovered line active even if persistence fails.
		err = d.persist(d.libPath, next)
		d.lib = next
	}
	if err != nil {
		d.notify("恢复上条线路失败", err)
	} else if d.tray != nil {
		_ = d.tray.Notify("已恢复上条线路", "新线路在 75 秒内未通过出口验证")
	}
	return true
}
