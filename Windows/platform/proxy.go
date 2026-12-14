package platform

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	proxyTypeDirect      uint32 = 1
	proxyTypeProxy       uint32 = 2
	loopbackProbeTimeout        = 180 * time.Millisecond
)

// loopbackPortAlive reports whether a local loopback proxy port is actively accepting TCP connections.
// Tests may replace this hook to verify live vs. dead loopback recovery deterministically.
var loopbackPortAlive = defaultLoopbackPortAlive

type proxyState struct {
	Flags  uint32
	Server string
}

var ErrProxyYielded = errors.New("系统代理设置已变更，保留当前设置")

// Lives for this desktop only. An unattended retry may only reclaim the known baseline.
type ProxyLease struct {
	owner    string
	baseline *proxyReceipt
	yielded  bool
}

type proxyReceipt struct {
	// Used only for foreground consent and future reclaims in this process.
	// Never put the PAC URL or bypass list in a durable receipt.
	policy          [32]byte
	Owner           string
	Before, Applied proxyState
	AppliedListener listenerID
	BeforeListeners map[string]listenerID
}
type proxyStore interface {
	snapshot() (proxyState, error)
	set(proxyState) error
	receipt() (*proxyReceipt, error)
	save(*proxyReceipt) error
	refresh() error
}

func isLoopbackHost(host string) bool {
	normalized := strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), ".")
	if strings.EqualFold(normalized, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(normalized)
	return err == nil && addr.IsLoopback()
}

func defaultLoopbackPortAlive(host string, port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	normalized := strings.Trim(strings.TrimSpace(host), "[]")
	portStr := strconv.Itoa(port)
	if strings.EqualFold(normalized, "localhost") {
		// Probe IPv4 and IPv6 loopback concurrently so Windows dead-port retries stay within 180ms total.
		ctx, cancel := context.WithTimeout(context.Background(), loopbackProbeTimeout)
		defer cancel()
		results := make(chan bool, 2)
		for _, ip := range []string{"127.0.0.1", "::1"} {
			go func(addr string) {
				var d net.Dialer
				conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(addr, portStr))
				if err == nil {
					_ = conn.Close()
					results <- true
					return
				}
				results <- false
			}(ip)
		}
		for range 2 {
			if <-results {
				cancel()
				return true
			}
		}
		return false
	}
	addr, err := netip.ParseAddr(normalized)
	if err != nil || !addr.IsLoopback() {
		return false
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(addr.Unmap().String(), portStr), loopbackProbeTimeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

var proxyAssignment = regexp.MustCompile(`\s*=\s*`)

// WinINet accepts spaces as well as semicolons. Keep the original Server
// string intact for exact restore unless a specific entry must be removed.
func proxySegments(server string) []string {
	if strings.ContainsAny(server, " \t\r\n") {
		server = proxyAssignment.ReplaceAllString(server, "=")
	}
	return strings.FieldsFunc(server, func(r rune) bool { return r == ';' || unicode.IsSpace(r) })
}

func parseProxySegment(segment string) (host string, port int, loopback bool, validPort bool) {
	ep := strings.TrimSpace(segment)
	if _, rhs, ok := strings.Cut(ep, "="); ok {
		ep = strings.TrimSpace(rhs)
	}
	if _, rhs, ok := strings.Cut(ep, "://"); ok {
		ep = strings.TrimSpace(rhs)
	}
	if slash := strings.IndexByte(ep, '/'); slash >= 0 {
		ep = ep[:slash]
	}
	if ep == "" {
		return "", 0, false, false
	}
	h, p, err := net.SplitHostPort(ep)
	if err != nil {
		if isLoopbackHost(ep) {
			return strings.Trim(ep, "[]"), 0, true, false
		}
		return "", 0, false, false
	}
	h = strings.TrimSuffix(h, ".")
	if !isLoopbackHost(h) {
		return h, 0, false, false
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return h, 0, true, false
	}
	return h, n, true, true
}

func sanitizeDeadLoopbackProxy(state proxyState, ownedIPv4Ports ...int) proxyState {
	probe := loopbackPortAlive
	if probe == nil {
		probe = defaultLoopbackPortAlive
	}
	return filterLoopbackProxy(state, ownedIPv4Ports, probe)
}

func filterLoopbackProxy(state proxyState, ownedIPv4Ports []int, probe func(string, int) bool) proxyState {
	if state.Flags&proxyTypeProxy == 0 {
		return state
	}
	type probeKey struct {
		host string
		port int
	}
	cache := make(map[probeKey]bool)
	parts := proxySegments(state.Server)
	kept := make([]string, 0, len(parts))
	droppedDead := false
	for _, raw := range parts {
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		host, port, loopback, validPort := parseProxySegment(part)
		if !loopback {
			kept = append(kept, part)
			continue
		}
		alive := false
		// These 127.0.0.1 listeners belong to the session and will exit with it.
		// localhost may also reach an independent proxy bound to ::1.
		if validPort && slices.Contains(ownedIPv4Ports, port) {
			if strings.EqualFold(host, "localhost") {
				host = "::1"
			} else if addr, err := netip.ParseAddr(host); err == nil && addr.Unmap().String() == "127.0.0.1" {
				validPort = false
			}
		}
		if validPort {
			key := probeKey{host: strings.ToLower(strings.Trim(host, "[]")), port: port}
			var ok bool
			if alive, ok = cache[key]; !ok {
				alive = probe(host, port)
				cache[key] = alive
			}
		}
		if alive {
			kept = append(kept, part)
		} else {
			droppedDead = true
		}
	}
	if !droppedDead {
		return state
	}
	if len(kept) == 0 {
		return withoutManualProxy(state)
	}
	return proxyState{Flags: state.Flags, Server: strings.Join(kept, ";")}
}

func (p proxyState) usesProxy(server string) bool {
	return p.Flags&proxyTypeProxy != 0 && p.Server == server
}

func (p proxyState) active(endpoint string) (bool, error) {
	if !p.usesProxy(endpoint) {
		return false, nil
	}
	if p.Flags != proxyTypeDirect|proxyTypeProxy {
		return false, errors.New("代理模式已变更，无法确认系统代理仍由本应用接管")
	}
	return true, nil
}

// Forget permission to reclaim, but keep an observed user opt-out.
func (l *ProxyLease) Reset() { *l = ProxyLease{yielded: l.yielded} }

func (l *ProxyLease) yield() {
	if l != nil {
		l.yielded = true
	}
}

func (l *ProxyLease) restoreProxyState(s proxyStore, r *proxyReceipt, current proxyState, owned []int) (bool, error) {
	wrote := false
	for attempt := 0; current.usesProxy(r.Applied.Server); attempt++ {
		if attempt == 2 {
			return false, errors.New("system proxy changed repeatedly during restore")
		}
		// Both the proxy settings and listener identity can change independently.
		// Check the settings on both sides of the listener lookup.
		_, native := s.(listenerStore)
		if native {
			latest, err := s.snapshot()
			if err != nil {
				return false, err
			}
			if latest != current {
				l.yield()
				current = latest
				continue
			}
		}
		var restore proxyState
		if current == r.Applied {
			// Never restore an unconfirmed loopback endpoint, even when querying it failed.
			restore, _ = r.prior(s, false, owned)
			if restore != r.Before {
				l.yield()
			}
		} else if native {
			// Preserve changed PAC/discovery flags, but remove our listener.
			restore = withoutManualProxy(current)
		} else {
			restore = sanitizeDeadLoopbackProxy(current, owned...)
		}
		replaced, err := r.replaced(s)
		if err != nil {
			return false, err
		}
		if replaced || restore == current {
			l.yield()
			return false, nil
		}
		if native && current == r.Applied && restore.Flags&proxyTypeProxy != 0 {
			// Recheck only the surviving entries. A prior PID may have
			// changed during our own GetProcessTimes query.
			remaining := *r
			remaining.Before = restore
			restore, _ = remaining.prior(s, false, nil)
			if restore != r.Before {
				l.yield()
			}
			// Looking up the old owner also takes time. Our endpoint may
			// have changed hands independently of the WinINet string.
			if replaced, err := r.replaced(s); err != nil {
				return false, err
			} else if replaced {
				l.yield()
				return false, nil
			}
		}
		latest, err := s.snapshot()
		if err != nil {
			return false, err
		}
		if latest != current {
			l.yield()
			current = latest
			continue
		}
		if err := s.set(restore); err != nil {
			return false, err
		}
		// A different process may have taken a previous port during the
		// final ownership check. Do not publish a known stale handoff.
		if native && restore.Flags&proxyTypeProxy != 0 {
			remaining := *r
			remaining.Before = restore
			safe, _ := remaining.prior(s, false, nil)
			if safe != restore {
				l.yield()
				live, err := s.snapshot()
				if err != nil {
					return false, err
				}
				if live == restore {
					if err = s.set(safe); err != nil {
						return false, err
					}
					restore = safe
				}
			}
		}
		wrote = true
		current = restore
		break
	}
	// An earlier attempt may have completed set but failed to refresh or read back.
	if err := s.refresh(); err != nil {
		return false, err
	}
	live, err := s.snapshot()
	if err != nil {
		return false, err
	}
	if live.usesProxy(r.Applied.Server) {
		return false, errors.New("system proxy release did not take effect")
	}
	if live != current {
		l.yield()
	}
	return wrote, nil
}

func withoutManualProxy(state proxyState) proxyState {
	flags := state.Flags &^ proxyTypeProxy
	if flags == 0 {
		flags = proxyTypeDirect
	}
	return proxyState{Flags: flags}
}

func (l *ProxyLease) giveUp(s proxyStore) error {
	l.yield()
	if err := s.save(nil); err != nil {
		return err
	}
	return ErrProxyYielded
}

func (l *ProxyLease) mayReclaim(s proxyStore, current proxyState) bool {
	if l.yielded {
		return false
	}
	if l.baseline == nil {
		return current.Flags&^proxyTypeDirect == 0
	}
	return l.baseline.matchesPrior(s, current)
}

// A durable intent precedes the native per-connection write.
func changeProxy(s proxyStore, endpoint string, ownedIPv4Ports ...int) error {
	return (*ProxyLease)(nil).change(s, endpoint, true, ownedIPv4Ports...)
}
func (l *ProxyLease) change(s proxyStore, endpoint string, explicit bool, ownedIPv4Ports ...int) error {
	r, e := s.receipt()
	if e != nil {
		return e
	}
	if r == nil && endpoint == "" {
		return nil
	}
	if r != nil && l != nil && l.owner != "" && r.Owner != l.owner {
		l.yield()
		if endpoint != "" {
			return ErrProxyYielded
		}
		return nil
	}
	current, e := s.snapshot()
	if e != nil {
		return e
	}
	if r != nil {
		if endpoint != "" && current == r.Applied && r.Applied.Server == endpoint {
			replaced, err := r.replaced(s)
			if err != nil {
				return err
			}
			if replaced {
				return l.giveUp(s)
			}
			if err := r.checkChild(s); err != nil {
				return err
			}
			return s.refresh()
		}
		if current != r.Applied {
			l.yield()
		}
		released, err := l.restoreProxyState(s, r, current, ownedIPv4Ports)
		if err != nil {
			return err
		}
		if e = s.save(nil); e != nil {
			return e
		}
		if endpoint == "" {
			if released {
				_ = FlushDNSCache()
			}
			return nil
		}
		current, e = s.snapshot()
		if e != nil {
			return e
		}
	}
	return l.apply(s, current, endpoint, explicit, ownedIPv4Ports)
}

// Read again around listener checks. Flushing a durable receipt or querying
// another process can take long enough for another manager to change WinINet.
func (l *ProxyLease) checkSettings(s proxyStore, expected proxyState) error {
	current, err := s.snapshot()
	if err != nil {
		return err
	}
	if current != expected {
		l.yield()
		return errors.New("system proxy changed during verification")
	}
	return nil
}

func (l *ProxyLease) apply(s proxyStore, current proxyState, endpoint string, explicit bool, ownedIPv4Ports []int) error {
	if l != nil && !explicit && !l.mayReclaim(s, current) {
		l.yielded = true
		return ErrProxyYielded
	}
	target := proxyState{Flags: 3, Server: endpoint} // DIRECT | PROXY; PAC and discovery flags are restored on release.
	r := &proxyReceipt{Before: current, Applied: target}
	var e error
	if l != nil {
		r.Owner = l.owner
	}
	r.Before, e = r.prior(s, true, ownedIPv4Ports)
	if e != nil {
		return errors.New("无法核实原代理所属进程，已保留系统设置")
	}
	// A lossy snapshot cannot be undone. Leave the entire manual setting
	// alone, including live siblings of a currently missing endpoint.
	if r.Before != current {
		l.yield()
		return ErrProxyYielded
	}
	if table, ok := s.(listenerStore); ok {
		r.AppliedListener, e = listenerAt(table, endpoint, true)
		if e != nil {
			return e
		}
	}
	if e = s.save(r); e != nil {
		return e
	}
	if e = l.checkSettings(s, current); e != nil {
		return errors.Join(e, s.save(nil))
	}
	if l != nil && !explicit && !l.mayReclaim(s, current) {
		return l.giveUp(s)
	}
	if _, ok := s.(listenerStore); ok {
		// The previous process can change without changing the proxy string.
		if e = r.checkChild(s); e == nil {
			if !r.matchesPrior(s, current) {
				return l.giveUp(s)
			}
			e = l.checkSettings(s, current)
		}
		if e != nil {
			return errors.Join(e, s.save(nil))
		}
	}
	if e = s.set(target); e == nil {
		e = s.refresh()
	}
	var live proxyState
	if e == nil {
		live, e = s.snapshot()
	}
	if e == nil && live != target {
		l.yield()
		e = errors.New("system proxy changed during apply")
		if !live.usesProxy(endpoint) {
			return errors.Join(e, s.save(nil))
		}
	}
	if e == nil {
		e = r.checkChild(s)
		if _, native := s.(listenerStore); native && e == nil {
			e = l.checkSettings(s, target)
			if p, ok := s.(policyReader); ok && e == nil {
				hash, err := p.policyHash()
				if err != nil || hash != r.policy {
					l.yield()
					e = errors.New("应用期间 PAC 或绕过列表发生变化")
				}
			}
		}
	}
	if e != nil {
		// A failed verification is not evidence that we still own the settings.
		return errors.Join(e, l.change(s, "", false, ownedIPv4Ports...))
	}
	if l != nil {
		l.baseline = r
		l.yielded = false
	}
	return nil
}
