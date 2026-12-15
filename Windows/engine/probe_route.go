package engine

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"time"
)

// The dedicated HTTP listener follows primary, even in global mode. A
// public IP on a DIRECT member would just be the original network's IP.
func (s *session) selectedRoute(ctx context.Context) ([]string, string) {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	if !validItem(s.routeRoot) {
		return nil, "route_unknown"
	}
	var view struct{ Now, Stamp, Pin, Reason string }
	if err := s.control.get(ctx, "/proxies/"+url.PathEscape(s.routeRoot)+"?yg-route=1", &view); err != nil {
		return nil, "controller_unavailable"
	}
	if view.Reason == "direct_selection" {
		return nil, "direct_selection"
	}
	if view.Reason != "" || view.Stamp == "" || !validProbePin(view.Pin) || (s.routeRoot == "GLOBAL" && view.Now != s.primary) {
		return nil, "route_unknown"
	}
	return []string{view.Stamp, view.Pin}, ""
}

func (e *Engine) lostRoute(s *session) {
	s.watchTime = time.Time{}
	if !localFailure(e.status.Evidence.Reason) {
		s.firstFailure, s.failedProbes = time.Time{}, 0
		e.status.clearProbe("route_unknown")
	}
}

// A lost event stream revokes its proof. Reconnect must earn a new one.
func (e *Engine) observeRoute(s *session, stamp string, at time.Time) {
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.active != s || s.ctx.Err() != nil {
		return
	}
	if stamp == "" || at.After(now) || now.Sub(at) >= 3*time.Second || at.Before(s.watchTime) {
		e.lostRoute(s)
		return
	}
	lost := s.watchStamp != "" && (s.watchTime.IsZero() || at.Sub(s.watchTime) >= 3*time.Second)
	moved := s.watchStamp != "" && s.watchStamp != stamp
	firstMismatch := s.watchStamp == "" && len(s.probeRoute) > 0 && s.probeRoute[0] != stamp
	s.watchStamp, s.watchTime = stamp, at
	epoch := e.pathHints.Load()
	if epoch != s.proofEpoch {
		if s.probeDone == nil {
			moved = true
		}
	}
	if lost || moved || firstMismatch {
		e.requestProbeLocked(s, probeSelection)
		s.probeAfter = now.Add(250 * time.Millisecond)
	}
}

// A fallback group or SSH transport can change without a desktop action.
// Check only local identities between full exit probes.
func (e *Engine) checkRoute(s *session) {
	if s.relaySlot == nil && (s.watchRoute || s.routeRoot == "") {
		return
	}
	e.mu.RLock()
	if e.active != s || s.probeDone != nil || e.networkUnavailable {
		e.mu.RUnlock()
		return
	}
	route, verified, relay := s.probeRoute, e.status.Evidence.CheckedAt, s.verifiedRelay
	healthy := e.status.Health == HealthHealthy
	e.mu.RUnlock()
	changed := s.relaySlot != nil && s.relaySlot.Load() != relay
	if !changed && healthy && s.routeRoot != "" && !s.watchRoute {
		current, reason := s.selectedRoute(s.ctx)
		changed = reason != "" || !slices.Equal(current, route)
	}
	if changed {
		e.mu.Lock()
		defer e.mu.Unlock()
		if s.probeDone == nil && e.status.Evidence.CheckedAt.Equal(verified) {
			e.requestProbeLocked(s, probeSelection)
		}
	}
}

// A pin is sent only to the two loopback probe APIs.
type probeInstanceKey struct{}

func validProbePin(pin string) bool {
	if pin == "" || len(pin) > 32*37-1 {
		return false
	}
	for id := range strings.SplitSeq(pin, ",") {
		if len(id) != 36 {
			return false
		}
		for i, c := range id {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				if c != '-' {
					return false
				}
			} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}

func (s *session) routeCurrent(now time.Time) bool {
	return !s.watchRoute || len(s.probeRoute) == 2 && s.watchStamp != "" && s.watchStamp == s.probeRoute[0] && !s.watchTime.After(now) && now.Sub(s.watchTime) < 3*time.Second
}

type pathResult struct {
	route      []string
	relay      *relayAttemptStdin
	latency    int
	ip, reason string
	checked    time.Time
}

func probePath(ctx context.Context, s *session) pathResult {
	var relay *relayAttemptStdin
	if s.relaySlot != nil {
		relay = s.relaySlot.Load()
		if relay == nil {
			return pathResult{reason: "relay_reconnecting", checked: time.Now().UTC()}
		}
	}
	before, reason := s.selectedRoute(ctx)
	if reason != "" {
		return pathResult{reason: reason, checked: time.Now().UTC(), relay: relay}
	}
	// Reserve a separate budget for confirming the selected route.
	measure, cancel := context.WithTimeout(context.WithValue(ctx, probeInstanceKey{}, before[len(before)-1]), 10*time.Second)
	latency, ip, checked := measurePath(measure, s)
	cancel()
	// Negative evidence can be just as stale as a positive reply. Never
	// restart a newly selected line based on failures of its predecessor.
	after, reason := s.selectedRoute(ctx)
	if reason != "" {
		return pathResult{reason: reason, checked: checked, relay: relay, route: before}
	}
	if !slices.Equal(before, after) || s.relaySlot != nil && s.relaySlot.Load() != relay {
		return pathResult{reason: "route_changed", checked: checked}
	}
	return pathResult{latency: latency, ip: ip, checked: checked, route: after, relay: relay}
}
