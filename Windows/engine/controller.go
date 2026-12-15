package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

type controller struct {
	base, secret string
	client       *http.Client
}

func newController(addr, secret string, p *child) controller {
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp4", address)
		if err != nil {
			return nil, err
		}
		if !ownedSocket(c, p.pid) {
			c.Close()
			return nil, errors.New("控制端口不属于当前 Mihomo 进程")
		}
		return c, nil
	}
	return controller{"http://" + addr, secret, &http.Client{Transport: &http.Transport{DialContext: dial, MaxIdleConnsPerHost: 16, ResponseHeaderTimeout: 12 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}
func (c controller) dialContext() func(context.Context, string, string) (net.Conn, error) {
	if c.client == nil {
		return nil
	}
	if tr, ok := c.client.Transport.(*http.Transport); ok && tr != nil {
		return tr.DialContext
	}
	return nil
}

func (c controller) request(ctx context.Context, method, path string, body any) (*http.Response, error) {
	if c.client == nil || c.base == "" {
		return nil, errors.New("本地控制器未就绪")
	}
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	if pin, _ := ctx.Value(probeInstanceKey{}).(string); validProbePin(pin) && strings.HasSuffix(req.URL.Path, "/delay") {
		req.Header.Set("X-YG-Probe", pin)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.client.Do(req)
	if err != nil {
		return nil, errors.New("本地控制器无法连接")
	}
	if res.StatusCode/100 != 2 {
		res.Body.Close()
		return nil, fmt.Errorf("本地控制器返回 HTTP %d", res.StatusCode)
	}
	return res, nil
}
func (c controller) json(ctx context.Context, method, path string, body, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := c.request(ctx, method, path, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 24<<20)).Decode(out); err != nil {
		return errors.New("无效的控制器响应")
	}
	return nil
}
func (c controller) get(ctx context.Context, path string, out any) error {
	return c.json(ctx, "GET", path, nil, out)
}
func (c controller) selectProxy(ctx context.Context, group, proxy string) error {
	return c.json(ctx, "PUT", "/proxies/"+url.PathEscape(group), map[string]string{"name": proxy}, nil)
}

const maxCloseConnectionConcurrency = 8

// CloseGroupConnections closes only active connections whose routing chains pass through group.
// If GET /connections fails, it returns the error and never falls back to global DELETE /connections.
func (c controller) CloseGroupConnections(ctx context.Context, group string) error {
	group = strings.TrimSpace(group)
	if group == "" {
		return nil
	}
	ids, err := c.groupConnections(ctx, []string{group})
	if err != nil {
		return err
	}
	return c.closeIDs(ctx, ids)
}

func (c controller) groupConnections(ctx context.Context, groups []string) ([]string, error) {
	targets := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		g = strings.TrimSpace(g)
		if g != "" {
			targets[g] = struct{}{}
		}
	}
	if len(targets) == 0 {
		return nil, nil
	}
	listCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var snapshot struct {
		Connections []struct {
			ID     string   `json:"id"`
			Chains []string `json:"chains"`
		} `json:"connections"`
	}
	if err := c.get(listCtx, "/connections", &snapshot); err != nil {
		return nil, fmt.Errorf("查询活跃连接失败: %w", err)
	}
	ids := make([]string, 0, len(snapshot.Connections))
	seen := make(map[string]struct{}, len(snapshot.Connections))
	for _, conn := range snapshot.Connections {
		id := strings.TrimSpace(conn.ID)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		matched := false
		for _, chain := range conn.Chains {
			if _, ok := targets[chain]; ok {
				matched = true
				break
			}
		}
		if matched {
			seen[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func (c controller) closeIDs(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}

	tasks := make(chan string)
	var mu sync.Mutex
	var errs []error
	var workers sync.WaitGroup
	workerCount := min(maxCloseConnectionConcurrency, len(ids))
	for range workerCount {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for id := range tasks {
				if err := c.closeConnection(ctx, id); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
			}
		}()
	}
dispatch:
	for _, id := range ids {
		select {
		case tasks <- id:
		case <-ctx.Done():
			mu.Lock()
			errs = append(errs, ctx.Err())
			mu.Unlock()
			break dispatch
		}
	}
	close(tasks)
	workers.Wait()
	return errors.Join(errs...)
}

func (c controller) closeConnection(ctx context.Context, id string) error {
	if c.client == nil || c.base == "" {
		return errors.New("本地控制器未就绪")
	}
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodDelete, c.base+"/connections/"+url.PathEscape(id), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	res, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("关闭连接 %s 失败: %w", id, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		res.Body.Close()
	}()
	if res.StatusCode/100 == 2 || res.StatusCode == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("关闭连接 %s 返回 HTTP %d", id, res.StatusCode)
}

const delayURL = "https://www.gstatic.com/generate_204"

func (c controller) delay(ctx context.Context, name string, group bool) (any, error) {
	path := "/proxies/"
	if group {
		path = "/group/"
	}
	path += url.PathEscape(name) + "/delay?timeout=5000&url=" + url.QueryEscape(delayURL)
	if group {
		var result map[string]int
		err := c.get(ctx, path, &result)
		if err == nil && len(result) > 0 {
			return result, nil
		}
		return c.groupDelays(ctx, name)
	}
	var result struct {
		Delay int `json:"delay"`
	}
	err := c.get(ctx, path, &result)
	return result.Delay, err
}

type proxyInfo struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Now     string   `json:"now,omitempty"`
	All     []string `json:"all,omitempty"`
	Alive   bool     `json:"alive"`
	Hidden  bool     `json:"hidden,omitempty"`
	History []struct {
		Delay int `json:"delay"`
	} `json:"history,omitempty"`
}

func (c controller) proxies(ctx context.Context) (map[string]proxyInfo, error) {
	var env struct{ Proxies map[string]proxyInfo }
	err := c.get(ctx, "/proxies", &env)
	for name, item := range env.Proxies {
		if name == "YG-DNS-PROXY" || item.Hidden {
			delete(env.Proxies, name)
			continue
		}
		item.All = slices.DeleteFunc(item.All, func(member string) bool { return member == "YG-DNS-PROXY" })
		env.Proxies[name] = item
	}
	return env.Proxies, err
}

// Older cores may decline batch delay for provider-backed selectors.
func (c controller) groupDelays(ctx context.Context, group string) (map[string]int, error) {
	proxies, err := c.proxies(ctx)
	if err != nil {
		return nil, err
	}
	p, ok := proxies[group]
	if !ok || len(p.All) == 0 {
		return nil, errors.New("找不到代理组")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tasks := make(chan string)
	result := map[string]int{}
	var mu sync.Mutex
	var workers sync.WaitGroup
	for i := 0; i < min(16, len(p.All)); i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for member := range tasks {
				d, err := c.delay(ctx, member, false)
				ms := 0
				if err == nil {
					ms, _ = d.(int)
				}
				mu.Lock()
				result[member] = ms
				mu.Unlock()
			}
		}()
	}
dispatch:
	for _, member := range p.All {
		item := proxies[member]
		if len(item.All) > 0 || slices.Contains([]string{"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"}, strings.ToUpper(member)) {
			continue
		}
		select {
		case tasks <- member:
		case <-ctx.Done():
			break dispatch
		}
	}
	close(tasks)
	workers.Wait()
	if len(result) == 0 && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return result, nil
}

func (e *Engine) accountSample(s *session, rx, tx int64, now time.Time) {
	if rx < s.rx || tx < s.tx {
		return
	}
	dr, dt := rx-s.rx, tx-s.tx
	interval := now.Sub(s.lastSample).Seconds()
	s.rx, s.tx, s.lastSample = rx, tx, now
	e.mu.Lock()
	if e.active != s {
		e.mu.Unlock()
		return
	}
	e.status.RX, e.status.TX = rx, tx
	if interval > 0 {
		e.status.RXRate = int64(float64(dr) / interval)
		e.status.TXRate = int64(float64(dt) / interval)
	}
	cb := e.stats
	e.mu.Unlock()
	if cb != nil && (dr > 0 || dt > 0) {
		cb(s.profile, dr, dt)
	}
}
func (e *Engine) sample(s *session) {
	if s.process != nil {
		select {
		case <-s.process.done:
			return
		default:
		}
	}
	s.sampleMu.Lock()
	defer s.sampleMu.Unlock()
	ctx, cancel := context.WithTimeout(s.ctx, 1200*time.Millisecond)
	defer cancel()
	var totals struct{ DownloadTotal, UploadTotal *int64 }
	if s.control.get(ctx, "/connections", &totals) == nil && totals.DownloadTotal != nil && totals.UploadTotal != nil {
		e.accountSample(s, *totals.DownloadTotal, *totals.UploadTotal, time.Now())
	}
}
func (e *Engine) readTraffic(s *session, idle time.Duration) bool {
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	path := "/traffic"
	if s.watchRoute {
		path += "?yg-watch=" + url.QueryEscape(s.routeRoot)
	}
	resp, err := s.control.request(ctx, "GET", path, nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	// ResponseHeaderTimeout doesn't cover a stalled streaming body.
	timer := time.AfterFunc(idle, cancel)
	defer timer.Stop()
	dec := json.NewDecoder(resp.Body)
	received := false
	for {
		var tick struct {
			Up, Down           int64
			UpTotal, DownTotal *int64
			Route              string
			At                 int64
			Event              bool
		}
		if dec.Decode(&tick) != nil || ctx.Err() != nil {
			return received
		}
		timer.Reset(idle)
		received = true
		if s.watchRoute {
			e.observeRoute(s, tick.Route, time.UnixMilli(tick.At))
			if tick.Event {
				continue
			}
		}
		if tick.UpTotal == nil || tick.DownTotal == nil {
			// Some core versions expose only rates here. Account actual bytes via /connections.
			e.sample(s)
		} else {
			s.sampleMu.Lock()
			e.accountSample(s, *tick.DownTotal, *tick.UpTotal, time.Now())
			s.sampleMu.Unlock()
		}
	}
}

func (e *Engine) traffic(s *session) {
	delay := time.Second
	for s.ctx.Err() == nil {
		if e.readTraffic(s, 10*time.Second) {
			delay = time.Second
		}
		e.mu.Lock()
		if e.active == s {
			e.status.RXRate, e.status.TXRate = 0, 0
			if s.watchRoute {
				e.lostRoute(s)
			}
		}
		e.mu.Unlock()
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(30*time.Second, delay*2)
	}
}

func (e *Engine) monitor(s *session) {
	go e.traffic(s)
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	check := time.NewTicker(5 * time.Second)
	defer check.Stop()
	e.requestProbe(s, probeRegular)
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
			e.requestProbe(s, probeRegular)
		case <-check.C:
			e.checkRoute(s)
		}
	}
}

type probeReason int

const (
	probeRegular probeReason = iota
	probeSelection
	probeNetwork
)

// The IP Helper callback must not block on a desktop lock or lose an A-B-A change.
func (e *Engine) MarkNetworkEvent() { e.pathHints.Add(1) }

// NetworkChanged signals a known change when the caller has no path identity.
func (e *Engine) NetworkChanged() { e.requestProbe(nil, probeNetwork) }

// SetNetworkPath coalesces repeated notifications for the same opaque path ID.
func (e *Engine) SetNetworkPath(pathID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.networkPath == pathID {
		return
	}
	e.networkPath = pathID
	if s := e.active; s != nil {
		s.resetDNS = s.process != nil
		// A new route has no history of failures. Unkeyed hints and duplicate
		// snapshots still preserve the current failure window.
		s.failedProbes = 0
		s.firstFailure = time.Time{}
		e.status.clearProbe("checking")
		if s.probeDone == nil {
			s.probeAfter = time.Time{}
		}
	}
	e.requestProbeLocked(e.active, probeNetwork)
}

// SetNetworkAvailable pauses path checks only. A stopped session stays stopped.
func (e *Engine) SetNetworkAvailable(available bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	unavailable := !available
	if e.networkUnavailable == unavailable {
		return
	}
	e.networkUnavailable = unavailable
	s := e.active
	if s == nil {
		return
	}
	s.probeAfter = time.Time{}
	if available {
		s.resetDNS = s.process != nil
		e.requestProbeLocked(s, probeNetwork)
		return
	}
	// Missing routes and time asleep are not failures of the selected node.
	s.failedProbes = 0
	s.firstFailure = time.Time{}
	e.status.clearProbe("network_unavailable")
	if s.probeCancel != nil {
		s.probeCancel()
	}
}

func (e *Engine) requestProbe(s *session, reason probeReason) <-chan struct{} {
	e.mu.Lock()
	defer e.mu.Unlock()
	if reason == probeNetwork {
		s = e.active
	}
	return e.requestProbeLocked(s, reason)
}

func (e *Engine) requestProbeLocked(s *session, reason probeReason) <-chan struct{} {
	if s == nil || s != e.active || e.networkUnavailable || s.ctx.Err() != nil || s.changing.Load() != 0 {
		return nil
	}
	now := time.Now()
	if reason != probeSelection && now.Before(s.probeAfter) {
		return s.probeDone
	}
	switch reason {
	case probeSelection:
		s.failedProbes, s.firstFailure = 0, time.Time{}
		e.status.clearProbe("checking")
		s.probeAfter = time.Time{}
		if s.probeCancel != nil {
			s.probeCancel()
		}
	case probeNetwork:
		if s.probePending {
			return s.probeDone
		}
		// Don't slide the deadline or queue more than one check for the latest path.
		e.status.clearProbe("checking")
		s.probeAfter = now.Add(1500 * time.Millisecond)
		s.probePending = s.probeCancel != nil
	}
	if s.probeDone == nil {
		s.probeDone = make(chan struct{})
		go e.runProbes(s)
	}
	return s.probeDone
}

// Invalidate only this controller's DNS answers. The Fake-IP pool still
// maps live flows, and the OS resolver can be shared by other managers.
func (s *session) flushResolver(ctx context.Context) bool {
	limited, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	return s.control.json(limited, http.MethodPost, "/cache/dns/flush", nil, nil) == nil
}

func (e *Engine) runProbes(s *session) {
	e.mu.Lock()
	rechecked := false
	for e.active == s && !e.networkUnavailable && s.ctx.Err() == nil {
		ctx, cancel := context.WithCancel(s.ctx)
		s.probeCancel = cancel
		wait := time.Until(s.probeAfter)
		e.mu.Unlock()
		if wait > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
		}
		e.probeMu.Lock()
		// Changes during the wait are covered by this request. Changes during
		// I/O invalidate it even while the debounce timer is active.
		e.mu.Lock()
		path, resetDNS := e.networkPath, s.resetDNS
		epoch := e.pathHints.Load()
		if epoch != s.proofEpoch {
			resetDNS = s.process != nil
			s.failedProbes, s.firstFailure = 0, time.Time{}
			e.status.clearProbe("checking")
		}
		s.probePending = false
		e.mu.Unlock()
		var result pathResult
		if resetDNS && !s.flushResolver(ctx) {
			result = pathResult{reason: "cache_unconfirmed", checked: time.Now().UTC()}
			if s.relaySlot != nil {
				result.relay = s.relaySlot.Load()
			}
		} else {
			result = probePath(ctx, s)
		}
		e.probeMu.Unlock()
		e.mu.Lock()
		canceled := ctx.Err() != nil
		cancel()
		if e.active != s {
			break
		}
		if epoch != e.pathHints.Load() {
			e.status.clearProbe("route_changed")
			s.failedProbes, s.firstFailure = 0, time.Time{}
			s.resetDNS = s.process != nil
			if rechecked {
				break
			}
			s.probePending = true
			s.probeAfter = time.Now().Add(300 * time.Millisecond)
		}
		if canceled || s.probePending || path != e.networkPath {
			// Further unkeyed hints make the recheck inconclusive. Let the next
			// tick try again instead of certifying stale data or looping forever.
			if !canceled && rechecked && e.networkPath == path {
				break
			}
			s.probePending, rechecked = false, true
			continue
		}
		s.resetDNS = result.reason == "cache_unconfirmed"
		if result.reason == "route_changed" && !rechecked {
			e.status.clearProbe("checking")
			rechecked = true
			s.probeAfter = time.Now().Add(1500 * time.Millisecond)
			continue
		}
		s.proofEpoch = epoch
		e.status.recordProbe(s, result)
		if s.failedProbes >= 3 {
			s.probeAfter = time.Now().Add(15 * time.Second)
		}
		break
	}
	close(s.probeDone)
	s.probeDone, s.probeCancel = nil, nil
	s.probePending = false
	e.mu.Unlock()
}

func (st *Status) clearProbe(reason string) {
	st.Health, st.ExitIP, st.LatencyMS, st.ExitVerified = HealthChecking, "", 0, false
	st.Evidence = ProbeEvidence{NetworkAvailable: reason != "network_unavailable", Latency: "unknown", Exit: "unknown", DNS: "unknown", Reason: reason}
}

func localFailure(reason string) bool {
	return reason == "controller_unavailable" || reason == "cache_unconfirmed"
}

func (st *Status) recordProbe(s *session, result pathResult) {
	if localFailure(st.Evidence.Reason) != localFailure(result.reason) || s.verifiedRelay != result.relay {
		s.failedProbes, s.firstFailure = 0, time.Time{}
	}
	if result.route != nil {
		if s.probeRoute != nil && !slices.Equal(s.probeRoute, result.route) {
			s.failedProbes, s.firstFailure = 0, time.Time{}
		}
		s.probeRoute = result.route
	}
	s.verifiedRelay = result.relay
	latency, ip, checked := result.latency, result.ip, result.checked
	if result.reason != "" {
		st.clearProbe(result.reason)
		st.Evidence.CheckedAt = checked
		st.Health = HealthDegraded
		if localFailure(result.reason) {
			st.Health = s.pathHealth(-1, "", checked)
		} else {
			// A deliberate direct choice or an indeterminate route is not
			// evidence of a broken node and must not start a repair loop.
			s.failedProbes = 0
		}
		return
	}
	st.clearProbe("probe_failed")
	st.LatencyMS, st.ExitIP = latency, ip
	st.Health = s.pathHealth(latency, ip, checked)
	ev := &st.Evidence
	ev.CheckedAt = checked
	// Neither a controller delay nor proxied HTTPS independently verifies system DNS.
	if s.primary != "" {
		ev.Latency = "failed"
		if latency > 0 {
			ev.Latency, ev.Reason = "verified", "exit_unverified"
		}
	}
	if s.probe != 0 {
		ev.Exit = "failed"
	}
	if ip != "" {
		st.LastVerifiedAt = checked
		ev.Exit, ev.Reason = "verified", "exit_verified"
	}
}

func (s *session) pathHealth(latency int, ip string, now time.Time) string {
	if ip != "" || latency > 0 {
		s.failedProbes = 0
		if ip != "" {
			return HealthHealthy
		}
		return HealthDegraded
	}
	if s.failedProbes == 0 {
		s.firstFailure = now
	}
	s.failedProbes++
	if s.failedProbes >= 3 && now.Sub(s.firstFailure) >= 45*time.Second {
		return HealthUnreachable
	}
	return HealthDegraded
}

func measurePath(ctx context.Context, s *session) (int, string, time.Time) {
	latency := -1
	var wg sync.WaitGroup
	if s.primary != "" && ctx.Err() == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if delay, err := s.control.delay(ctx, s.primary, false); err == nil {
				latency, _ = delay.(int)
			}
		}()
	}
	ip := probeExitIP(ctx, s)
	checked := time.Now().UTC()
	wg.Wait()
	return latency, ip, checked
}

func (s *session) exitProbeClient() *http.Client {
	if s.probe == 0 {
		return nil
	}
	s.probeClientOnce.Do(func() {
		proxy, _ := url.Parse("http://" + loopback(s.probe))
		transport := &http.Transport{
			Proxy: http.ProxyURL(proxy),
			GetProxyConnectHeader: func(ctx context.Context, _ *url.URL, _ string) (http.Header, error) {
				id, _ := ctx.Value(probeInstanceKey{}).(string)
				if !validProbePin(id) {
					return nil, errors.New("缺少出口实例标识")
				}
				return http.Header{"X-Yg-Probe": {id}}, nil
			},
			DialContext:       s.control.dialContext(),
			DisableKeepAlives: true, // Verify a fresh path even if the previous group still has open connections.
		}
		s.probeClient.Store(&http.Client{
			Transport:     transport,
			Timeout:       5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		})
	})
	return s.probeClient.Load()
}
func probeExitIP(ctx context.Context, s *session) string {
	client := s.exitProbeClient()
	if client == nil {
		return ""
	}
	const trace = "https://www.cloudflare.com/cdn-cgi/trace"
	for _, address := range []string{trace, "https://api.ipify.org"} {
		if ctx.Err() != nil {
			return ""
		}
		req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
		if err != nil {
			return ""
		}
		req.Header.Set("Cache-Control", "no-cache")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4097))
		resp.Body.Close()
		if ctx.Err() != nil || resp.StatusCode != 200 || readErr != nil || len(raw) > 4096 {
			continue
		}
		if !freshExitHeaders(resp.Header, time.Now()) {
			continue
		}
		value := strings.TrimSpace(string(raw))
		if address == trace {
			value = traceIP(value)
		}
		if ip, err := netip.ParseAddr(value); err == nil && ip.Zone() == "" && isExitIP(ip.Unmap()) {
			return ip.Unmap().String()
		}
	}
	return ""
}

func freshExitHeaders(h http.Header, now time.Time) bool {
	if age := h.Values("Age"); len(age) > 1 || len(age) == 1 && age[0] != "0" {
		return false
	}
	if dates := h.Values("Date"); len(dates) > 0 {
		date, err := http.ParseTime(dates[0])
		if len(dates) > 1 || err != nil || now.Sub(date) >= time.Minute || date.Sub(now) > time.Minute {
			return false
		}
	}
	if types := h.Values("Content-Type"); len(types) > 0 {
		typ, _, err := mime.ParseMediaType(types[0])
		if len(types) > 1 || err != nil || typ != "text/plain" {
			return false
		}
	}
	return true
}

func traceIP(body string) string {
	var value string
	for _, line := range strings.Split(body, "\n") {
		key, v, ok := strings.Cut(strings.TrimSuffix(line, "\r"), "=")
		if !ok || key == "" {
			return ""
		}
		switch key {
		case "ip":
			if value != "" || v == "" {
				return ""
			}
			value = v
		case "h":
			if !strings.EqualFold(v, "www.cloudflare.com") {
				return ""
			}
		case "visit_scheme":
			if v != "https" {
				return ""
			}
		}
	}
	return value
}

// GlobalUnicast also includes several reserved, test and documentation blocks.
var syntheticRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/29"), netip.MustParsePrefix("192.0.0.8/32"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("100:0:0:1::/64"),
	netip.MustParsePrefix("2001:2::/48"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
}

func isExitIP(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, r := range syntheticRanges {
		if r.Contains(ip) {
			return false
		}
	}
	return true
}

// Mihomo's controller can become available even if an inbound listener failed.
func verifyListeners(s *session, ports []int) error {
	ctx, cancel := context.WithTimeout(s.ctx, 3*time.Second)
	defer cancel()
	dial := s.control.dialContext()
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	for _, port := range ports {
		if port == 0 {
			continue
		}
		for {
			conn, err := dial(ctx, "tcp4", loopback(port))
			if err == nil {
				conn.Close()
				break
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("Mihomo 未能监听本机端口 %d", port)
			case <-s.process.done:
				return errors.New("Mihomo 进程意外退出")
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	return nil
}

// The core reports individual rejected classical entries only in its logs.
// Require the full validated count before allowing the TUN lease to capture traffic.
func awaitRuleProviders(s *session, expected map[string]int) error {
	if len(expected) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		var live struct{ Providers map[string]provider }
		if s.control.get(ctx, "/providers/rules", &live) == nil {
			ready := true
			for name, count := range expected {
				p, exists := live.Providers[name]
				if !exists || count <= 0 || p.RuleCount != count {
					ready = false
					break
				}
			}
			if ready {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("核心未完整加载已验证的规则提供者，TUN 启动已取消")
		case <-s.process.done:
			return errors.New("核心在加载规则提供者时退出")
		case <-ticker.C:
		}
	}
}
