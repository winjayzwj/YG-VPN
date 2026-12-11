package platform

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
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
type proxyReceipt struct{ Before, Applied proxyState }
type proxyStore interface {
	snapshot() (proxyState, error)
	set(proxyState) error
	receipt() (*proxyReceipt, error)
	save(*proxyReceipt) error
	refresh() error
}

func isLoopbackHost(host string) bool {
	normalized := strings.Trim(strings.TrimSpace(host), "[]")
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
	if state.Flags&proxyTypeProxy == 0 {
		return state
	}
	probe := loopbackPortAlive
	if probe == nil {
		probe = defaultLoopbackPortAlive
	}
	type probeKey struct {
		host string
		port int
	}
	cache := make(map[probeKey]bool)
	parts := strings.Split(state.Server, ";")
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
		flags := state.Flags &^ proxyTypeProxy
		if flags == 0 {
			flags = proxyTypeDirect
		}
		return proxyState{Flags: flags}
	}
	return proxyState{Flags: state.Flags, Server: strings.Join(kept, ";")}
}

// A durable intent precedes the native per-connection write.
func changeProxy(s proxyStore, endpoint string, ownedIPv4Ports ...int) error {
	r, e := s.receipt()
	if e != nil {
		return e
	}
	if r == nil && endpoint == "" {
		return nil
	}
	current, e := s.snapshot()
	if e != nil {
		return e
	}
	if r != nil {
		if endpoint != "" && current == r.Applied && r.Applied.Server == endpoint {
			return s.refresh()
		}
		restore := current
		if current == r.Applied {
			restore = sanitizeDeadLoopbackProxy(r.Before, ownedIPv4Ports...)
		} else if current.Server == r.Applied.Server {
			// Preserve changed PAC/discovery flags, but release our dead endpoint.
			restore = sanitizeDeadLoopbackProxy(current, ownedIPv4Ports...)
		}
		if restore != current {
			// Probing loopback can take time. Respect a takeover during that probe.
			latest, e := s.snapshot()
			if e != nil {
				return e
			}
			if latest == current {
				if e = s.set(restore); e != nil {
					return e
				}
			}
		}
		if e = s.refresh(); e != nil {
			return e
		}
		if e = s.save(nil); e != nil {
			return e
		}
		if endpoint == "" {
			_ = FlushDNSCache()
			return nil
		}
		current, e = s.snapshot()
		if e != nil {
			return e
		}
	}
	before := sanitizeDeadLoopbackProxy(current, ownedIPv4Ports...)
	target := proxyState{Flags: 3, Server: endpoint} // DIRECT | PROXY; PAC and discovery flags are restored on release.
	if e = s.save(&proxyReceipt{Before: before, Applied: target}); e != nil {
		return e
	}
	// Flushing the intent can take time. Relinquish it if another manager wrote meanwhile.
	latest, e := s.snapshot()
	if e != nil {
		return errors.Join(e, s.save(nil))
	}
	if latest != current {
		return errors.Join(errors.New("system proxy changed before applying"), s.save(nil))
	}
	if e = s.set(target); e == nil {
		e = s.refresh()
	}
	if e != nil {
		return errors.Join(e, changeProxy(s, "", ownedIPv4Ports...))
	}
	live, e := s.snapshot()
	if e != nil {
		rollbackErr := s.set(before)
		if rollbackErr == nil {
			rollbackErr = s.refresh()
		}
		if rollbackErr == nil {
			rollbackErr = s.save(nil)
		}
		return errors.Join(e, rollbackErr)
	}
	if live != target {
		return errors.Join(errors.New("system proxy changed during apply"), s.save(nil))
	}
	return nil
}
