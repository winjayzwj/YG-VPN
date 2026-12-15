package platform

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/idna"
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
var ErrProxyBypassed = errors.New("当前绕过规则排除了完整的 Web 协议")

// Lives for this desktop only. An unattended retry may only reclaim the known baseline.
type ProxyLease struct {
	owner     string
	baseline  *proxyReceipt
	yielded   bool
	withdrawn bool
	review    bool
}

// ReviewMessage never includes the saved address, PAC URL or bypass rules.
func (l ProxyLease) ReviewMessage() string {
	if l.review {
		return "原系统代理无法完整核实，已暂停自动接管，请检查 Windows 代理设置"
	}
	return ""
}

type proxyReceipt struct {
	// Only the fingerprint, never the PAC URL or bypass list, survives a crash.
	PolicyHash      [32]byte `json:",omitzero"`
	Pending         bool     `json:",omitempty"`
	Withdrawn       bool     `json:",omitempty"`
	Owner           string
	Before, Applied proxyState
	AppliedListener listenerID
	BeforeListeners map[string]listenerID
	Unverified      *proxyState `json:",omitempty"`
	Correction      *proxyState `json:",omitempty"`
}

// Keep only a boolean outside the short-lived restoration receipt.
type proxyPreference interface {
	autoBlocked() (bool, error)
	blockAuto(bool) error
}

type proxyStore interface {
	snapshot() (proxyState, error)
	set(proxyWrite) error
	receipt() (*proxyReceipt, error)
	save(*proxyReceipt) error
	refresh() error
}

// Match the address a browser will actually contact, without resolving names.
// Keep the original ProxyServer string for the receipt and for exact restore.
func proxyLoopback(host string) (string, bool) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String(), ip.IsLoopback()
	}
	if strings.Contains(host, "%") {
		decoded, err := url.PathUnescape(host)
		if err != nil {
			return "", false
		}
		host = decoded
	}
	if strings.IndexFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) >= 0 {
		ascii, err := idna.Lookup.ToASCII(host)
		if err != nil {
			return "", false
		}
		host = ascii
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "localhost", true
	}
	if host == "" || host[0] < '0' || host[0] > '9' {
		return host, false
	}
	// WHATWG IPv4 permits 1–4 decimal, octal or hex parts. The final
	// part takes the remaining bytes, so 127.1 and 0177.01 name 127.0.0.1.
	parts := strings.SplitN(host, ".", 5)
	if len(parts) > 4 {
		return host, false
	}
	var value uint64
	for i, part := range parts {
		width, base := 8, 10
		if i == len(parts)-1 {
			width = 32 - 8*i
		}
		if strings.HasPrefix(part, "0x") {
			base, part = 16, part[2:]
			if part == "" {
				part = "0"
			}
		} else if len(part) > 1 && part[0] == '0' {
			base = 8
		}
		n, err := strconv.ParseUint(part, base, width)
		if err != nil {
			return host, false
		}
		value = value<<width | n
	}
	ip := netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
	return ip.String(), ip.IsLoopback()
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

// Preserve the original bytes and separators of surviving entries, including
// spaces either side of "=". Chromium can also supply comma fallback lists.
var proxyEntry = regexp.MustCompile(`(?:[A-Za-z][A-Za-z0-9+.-]*[\s\v\x85\p{Z}]*=[\s\v\x85\p{Z}]*)?[^;\s\v\x85\p{Z}]+`)

func parseProxySegment(segment string) (host string, port int, loopback bool, validPort bool) {
	ep := strings.TrimSpace(segment)
	kind := ""
	if protocol, rhs, ok := strings.Cut(ep, "="); ok && !strings.ContainsAny(protocol, ":/?#") {
		if strings.EqualFold(strings.TrimSpace(protocol), "socks") {
			kind = "socks"
		}
		ep = strings.TrimSpace(rhs)
	}
	if scheme, rhs, ok := strings.Cut(ep, "://"); ok {
		kind = strings.ToLower(scheme)
		ep = strings.TrimSpace(rhs)
	}
	ep, _, _ = strings.Cut(ep, "/")
	h, p, err := net.SplitHostPort(ep)
	if err != nil {
		h = ep
	}
	h, local := proxyLoopback(h)
	if !local {
		return h, 0, false, false
	}
	if err != nil || p == "" {
		// Reserve the implicit port but never use a guessed default as
		// permission to take over an incompletely specified proxy.
		switch kind {
		case "socks", "socks4", "socks5":
			port = 1080
		case "https", "quic":
			port = 443
		default:
			port = 80
		}
		return h, port, true, false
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
	var kept strings.Builder
	previous := 0
	droppedDead := false
	for _, span := range proxyEntry.FindAllStringIndex(state.Server, -1) {
		part := state.Server[span[0]:span[1]]
		host, port, loopback, validPort := parseProxySegment(part)
		alive := !loopback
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
			if kept.Len() > 0 {
				kept.WriteString(state.Server[previous:span[0]])
			}
			kept.WriteString(part)
		} else {
			droppedDead = true
		}
		previous = span[1]
	}
	if !droppedDead {
		return state
	}
	if kept.Len() == 0 {
		return withoutManualProxy(state)
	}
	return proxyState{Flags: state.Flags, Server: kept.String()}
}

// An inherited catch-all bypass makes a working local exit probe a false
// indication of system web traffic. Leave site-specific exceptions intact.
const (
	skipHTTP = 1 << iota
	skipHTTPS
	skipWeb = skipHTTP | skipHTTPS
)

func webBypass(list string) int {
	if !strings.Contains(list, "*") {
		return 0
	}
	mask := 0
	for _, token := range strings.FieldsFunc(list, func(r rune) bool { return r == ';' || r == ',' }) {
		rule := strings.ToLower(strings.TrimSpace(token))
		scope := skipWeb
		if scheme, rest, ok := strings.Cut(rule, "://"); ok {
			switch scheme {
			case "http":
				scope = skipHTTP
			case "https":
				scope = skipHTTPS
			default:
				continue
			}
			rule = rest
		}
		host, port, limited := strings.Cut(rule, ":")
		if limited {
			switch port {
			case "80":
				scope &= skipHTTP
			case "443":
				scope &= skipHTTPS
			default:
				continue
			}
		}
		// A dotted wildcard also covers ordinary public hostnames, unlike
		// a specific suffix. Repeated stars have the same coverage.
		if strings.HasPrefix(host, "*") && strings.HasSuffix(host, "*") {
			switch strings.Trim(host, "*") {
			case "", ".":
				mask |= scope
			}
		}
	}
	return mask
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

func (l *ProxyLease) Withdraw() { l.yielded, l.withdrawn = true, true }

func (l *ProxyLease) yield() {
	if l != nil {
		l.yielded = true
	}
}

func (l *ProxyLease) restoreProxyState(s proxyStore, r *proxyReceipt, current proxyState, owned []int) (*proxyState, error) {
	var written *proxyState
	var policy [32]byte
	_, native := s.(listenerStore)
	for attempt := 0; current.usesProxy(r.Applied.Server); attempt++ {
		if attempt == 2 {
			return nil, errors.New("system proxy changed repeatedly during restore")
		}
		if native {
			latest, hash, err := settings(s)
			if err != nil {
				return nil, err
			}
			if latest != current {
				if err := l.withdraw(s, r); err != nil {
					return nil, err
				}
				current = latest
				continue
			}
			policy = hash
			if r.PolicyHash != policy && (r.PolicyHash != ([32]byte{}) || r.Before.Flags&4 != 0) {
				if err := l.withdraw(s, r); err != nil {
					return nil, err
				}
			}
		}
		var restore proxyState
		switch {
		case current == r.Applied && !r.Withdrawn:
			var uncertain error
			restore, uncertain = r.prior(s, false, owned)
			if uncertain != nil && !errors.Is(uncertain, errPriorUnknown) {
				// A transient process or TCP table read is not proof of a dead listener.
				restore, uncertain = r.prior(s, false, owned)
			}
			if uncertain != nil {
				if l != nil {
					l.review = true
				}
				// Keep unverified settings visible but disabled if no sibling survived.
				if restore.Flags&proxyTypeProxy == 0 && r.Before.Server != r.Applied.Server {
					restore.Server = r.Before.Server
				}
			}
			if restore != r.Before {
				l.yield()
			}
		case native:
			restore = withoutManualProxy(current)
		default:
			restore = sanitizeDeadLoopbackProxy(current, owned...)
		}
		replaced, err := r.replaced(s)
		if err != nil {
			return nil, err
		}
		if replaced || restore == current {
			l.yield()
			return nil, nil
		}
		// Journal the intended handoff before the first write, including a crash before readback.
		if native {
			if err := r.stageReturn(s, restore); err != nil {
				return nil, err
			}
		}
		latest, err := s.snapshot()
		if err != nil {
			return nil, err
		}
		if latest != current {
			if err := l.withdraw(s, r); err != nil {
				return nil, err
			}
			current = latest
			continue
		}
		if err := r.write(s, current, restore, policy); err != nil {
			if errors.Is(err, errPriorChanged) {
				l.yield()
				continue
			}
			if !errors.Is(err, ErrProxyYielded) {
				return nil, err
			}
			if err = l.withdraw(s, r); err != nil {
				return nil, err
			}
			if current, err = s.snapshot(); err != nil {
				return nil, err
			}
			continue
		}
		written = &restore
		current = restore
		break
	}
	// A manual setting that already belongs to another manager needs
	// no WinINet notification from us. Still verify that our port stayed off.
	if written != nil || current.Flags&proxyTypeProxy == 0 {
		if err := s.refresh(); err != nil {
			return nil, err
		}
	}
	live, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	if live.usesProxy(r.Applied.Server) {
		return nil, errors.New("system proxy release did not take effect")
	}
	if live != current {
		l.yield()
		return nil, nil
	}
	if !native || written == nil || current.Flags&proxyTypeProxy == 0 {
		return written, nil
	}
	// A previous listener may have been replaced inside the native setter.
	safe := r.safePrior(s, current)
	if safe == current {
		return written, nil
	}
	l.yield()
	latest, hash, err := settings(s)
	if err != nil {
		return nil, err
	}
	if latest != current || hash != policy {
		if l != nil && hash != policy {
			l.review = true
		}
		return nil, nil
	}
	if safe.Flags&proxyTypeProxy != 0 {
		r.Correction = &safe
		if err = s.save(r); err != nil {
			return nil, err
		}
		if r.safePrior(s, safe) != safe {
			return nil, errors.New("纠正期间原代理再次变更")
		}
	}
	if err = r.write(s, latest, safe, policy); err != nil {
		if errors.Is(err, ErrProxyYielded) {
			return nil, errors.New("纠正代理时设置再次变更")
		}
		return nil, err
	}
	if err = s.refresh(); err != nil {
		return nil, err
	}
	live, err = s.snapshot()
	if err != nil {
		return nil, err
	}
	if live == current || live.usesProxy(r.Applied.Server) || live == safe && r.safePrior(s, safe) != safe {
		return nil, errors.New("未能确认代理恢复，保留恢复记录")
	}
	if live != safe {
		return nil, nil
	}
	return &safe, nil
}

func withoutManualProxy(state proxyState) proxyState {
	flags := state.Flags &^ proxyTypeProxy
	if flags == 0 {
		flags = proxyTypeDirect
	}
	return proxyState{Flags: flags}
}

// ErrProxyYielded keeps the local session alive. A failed cleanup must
// never be mistaken for a successful handoff by errors.Is.
func (l *ProxyLease) finish(s proxyStore, cause error) error {
	if errors.Is(cause, ErrProxyYielded) || l != nil && l.yielded {
		if err := l.block(s); err != nil {
			return err
		}
	}
	if err := s.save(nil); err != nil {
		return err
	}
	return cause
}

// Once a handoff was observed, a later identical proxy string does not
// authorize restoring an older owner's settings.
func (l *ProxyLease) relinquish(s proxyStore, endpoint string) error {
	l.Withdraw()
	r, err := s.receipt()
	if err != nil || r == nil || l.owner == "" || r.Owner != l.owner || r.Applied.Server != endpoint {
		return err
	}
	return l.withdraw(s, r)
}

// Preserve cleanup authority while revoking permission to re-enable the
// previous manager. A subsequent failure or restart cannot reissue it.
func (l *ProxyLease) withdraw(s proxyStore, r *proxyReceipt) error {
	if l != nil {
		l.Withdraw()
	}
	if r.Withdrawn {
		return nil
	}
	r.Withdrawn = true
	return errors.Join(s.save(r), l.block(s))
}

func (l *ProxyLease) handoff(s proxyStore, r *proxyReceipt) error {
	if l == nil || l.owner == "" {
		return l.finish(s, ErrProxyYielded)
	}
	if err := l.withdraw(s, r); err != nil {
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
		if r.Unverified != nil && *r.Unverified == current || r.Correction != nil && *r.Correction == current {
			if r.safePrior(s, current) != current {
				if err := l.block(s); err != nil {
					return err
				}
				return errors.New("恢复后的代理监听者已变化，请确认系统代理设置")
			}
			if err := s.refresh(); err != nil {
				return err
			}
			latest, err := s.snapshot()
			if err != nil {
				return err
			}
			if latest != current || r.safePrior(s, current) != current {
				return errors.New("代理恢复尚未确认")
			}
			if err = l.finish(s, nil); err != nil {
				return err
			}
			if endpoint != "" {
				return ErrProxyYielded
			}
			return nil
		}
		if r.Pending && r.Before.Flags&proxyTypeProxy == 0 && current.usesProxy(r.Before.Server) && current.Server != r.Applied.Server {
			// A flags-only write and a deliberate external enable look identical.
			// Do not undo another manager. Surface the ambiguity to the desktop.
			if err := l.block(s); err != nil {
				return err
			}
			if l != nil {
				l.review = true
			}
			if err := s.save(nil); err != nil {
				return err
			}
			if l != nil && l.owner != "" {
				return errors.New(l.ReviewMessage())
			}
			return nil
		}
		if r.Pending || r.Withdrawn {
			r.Withdrawn = true
			l.yield()
		} else if current != r.Applied || (l != nil && l.withdrawn && l.owner == r.Owner) {
			// A partially applied release can expose the original flags plus
			// our manual bit. Retrying that exact cleanup cannot revive a
			// previous manual proxy. A recorded withdrawal always wins.
			partial := current.usesProxy(r.Applied.Server) && withoutManualProxy(current) == r.Before && (l == nil || !l.withdrawn)
			if partial {
				l.yield()
			} else if err := l.withdraw(s, r); err != nil {
				return err
			}
		}
		if !r.Withdrawn && endpoint != "" && current == r.Applied && r.Applied.Server == endpoint {
			replaced, err := r.replaced(s)
			if err != nil {
				return err
			}
			if replaced {
				return l.finish(s, ErrProxyYielded)
			}
			if err := r.checkChild(s); err != nil {
				return err
			}
			if err := confirmEndpoint(s, endpoint); err != nil {
				if errors.Is(err, ErrProxyYielded) {
					return l.finish(s, err)
				}
				return err
			}
			return s.refresh()
		}
		released, err := l.restoreProxyState(s, r, current, ownedIPv4Ports)
		if err != nil {
			return err
		}
		if e = l.finish(s, nil); e != nil {
			return e
		}
		if endpoint == "" {
			if released != nil {
				// Flushing the journal may take longer than a handoff. Do not
				// invalidate another manager's DNS cache after it has taken over.
				if r.safePrior(s, *released) != *released || r.verify(s, *released) != nil {
					return l.block(s)
				}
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
func (r *proxyReceipt) verify(s proxyStore, expected proxyState) error {
	live, hash, err := settings(s)
	if err != nil {
		return err
	}
	if live != expected || hash != r.PolicyHash {
		// If our endpoint is still active, the owner-checked cleanup must
		// remove it without restoring changed PAC/discovery settings.
		if expected == r.Applied && live.usesProxy(expected.Server) {
			return errors.New("应用期间代理策略发生变化")
		}
		return ErrProxyYielded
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
	if p, ok := s.(policyReader); ok {
		live, policy, err := p.snapshotPolicy()
		if err != nil {
			return err
		}
		if live != current {
			l.yield()
			return ErrProxyYielded
		}
		r.PolicyHash = policy
	}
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
	_, r.Pending = s.(listenerStore)
	if e = s.save(r); e != nil {
		return e
	}
	if e = r.verify(s, current); e != nil {
		return l.finish(s, e)
	}
	if l != nil && !explicit && !l.mayReclaim(s, current) {
		return l.finish(s, ErrProxyYielded)
	}
	if _, ok := s.(listenerStore); ok {
		// The previous process can change without changing the proxy string.
		if !r.matchesPrior(s, current) {
			return l.finish(s, ErrProxyYielded)
		}
		if e = r.checkChild(s); e != nil {
			return l.finish(s, e)
		}
		if !r.matchesPrior(s, current) {
			return l.finish(s, ErrProxyYielded)
		}
	}
	if e = r.write(s, current, target, r.PolicyHash); errors.Is(e, ErrProxyYielded) || errors.Is(e, errProxyNotice) {
		return l.finish(s, ErrProxyYielded)
	}
	if r.Pending {
		// A failed WinINet call may have changed the endpoint. Leave the
		// intent for session.close, after our own listener has stopped.
		if e != nil {
			return e
		}
		r.Pending = false
		if e = s.save(r); e != nil {
			// The native call returned success. We still hold the original lease lock.
			live, readErr := s.snapshot()
			if readErr != nil {
				return errors.Join(e, readErr)
			}
			if live != r.Applied {
				l.yield()
			}
			if _, undo := l.restoreProxyState(s, r, live, ownedIPv4Ports); undo != nil {
				return errors.Join(e, undo)
			}
			return l.finish(s, e)
		}
	}
	if e == nil {
		e = s.refresh()
	}
	var live proxyState
	if e == nil {
		live, e = s.snapshot()
	}
	if e == nil && live != target {
		l.yield()
		if !live.usesProxy(endpoint) {
			return l.handoff(s, r)
		}
		e = errors.New("system proxy changed during apply")
	}
	if e == nil {
		e = r.checkChild(s)
		if _, native := s.(listenerStore); native && e == nil {
			e = r.verify(s, target)
			if errors.Is(e, ErrProxyYielded) {
				return l.handoff(s, r)
			}
		}
	}
	if e != nil {
		// A failed verification is not evidence that we still own the settings.
		if rollback := l.change(s, "", false, ownedIPv4Ports...); rollback != nil {
			return rollback
		}
		return e
	}
	if l != nil {
		l.baseline = r
		l.yielded = false
	}
	return nil
}
