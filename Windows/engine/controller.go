package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	return c.closeGroupsConnections(ctx, []string{group})
}

func (c controller) closeGroupsConnections(ctx context.Context, groups []string) error {
	targets := make(map[string]struct{}, len(groups))
	for _, g := range groups {
		g = strings.TrimSpace(g)
		if g != "" {
			targets[g] = struct{}{}
		}
	}
	if len(targets) == 0 {
		return nil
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
		return fmt.Errorf("查询活跃连接失败: %w", err)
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
func (e *Engine) traffic(s *session) {
	for s.ctx.Err() == nil {
		resp, err := s.control.request(s.ctx, "GET", "/traffic", nil)
		if err == nil {
			dec := json.NewDecoder(resp.Body)
			for {
				var tick struct {
					Up, Down           int64
					UpTotal, DownTotal *int64
				}
				if dec.Decode(&tick) != nil {
					break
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
			resp.Body.Close()
		}
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}
func (e *Engine) monitor(s *session) {
	go e.traffic(s)
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		e.probe(s)
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (e *Engine) probe(s *session) {
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	latency := -1
	var ip string
	var wg sync.WaitGroup
	if s.primary != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if delay, err := s.control.delay(ctx, s.primary, false); err == nil {
				latency, _ = delay.(int)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		ip = probeExitIP(ctx, s)
	}()
	wg.Wait()
	e.mu.Lock()
	defer e.mu.Unlock()
	if s == e.active {
		e.status.LatencyMS = latency
		if ip != "" {
			e.status.ExitIP = ip
		}
	}
}
func (s *session) exitProbeClient() *http.Client {
	if s.probe == 0 {
		return nil
	}
	s.probeClientOnce.Do(func() {
		proxy, _ := url.Parse("http://" + loopback(s.probe))
		transport := &http.Transport{
			Proxy:               http.ProxyURL(proxy),
			DialContext:         s.control.dialContext(),
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     60 * time.Second,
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
	for _, address := range []string{"https://www.cloudflare.com/cdn-cgi/trace", "https://api.ipify.org"} {
		req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
		if err != nil {
			return ""
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != 200 || readErr != nil {
			continue
		}
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if ip, err := netip.ParseAddr(strings.TrimSpace(strings.TrimPrefix(line, "ip="))); err == nil {
				return ip.String()
			}
		}
	}
	return ""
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
