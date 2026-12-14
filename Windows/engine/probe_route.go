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
	group := s.primary
	if s.global {
		group = "GLOBAL"
	}
	var path []string
	for group == "GLOBAL" || slices.Contains(s.groups, group) {
		if !validItem(group) || len(path) >= 16 || slices.Contains(path, group) {
			return nil, "route_unknown"
		}
		var member proxyInfo
		if err := s.control.get(ctx, "/proxies/"+url.PathEscape(group), &member); err != nil {
			return nil, "controller_unavailable"
		}
		switch member.Type {
		case "Selector", "Fallback", "URLTest":
		default:
			// A load balancer need not have a single current member.
			return nil, "route_unknown"
		}
		if !validItem(member.Now) || member.All != nil && !slices.Contains(member.All, member.Now) {
			return nil, "route_unknown"
		}
		switch strings.ToUpper(member.Now) {
		case "DIRECT", "COMPATIBLE":
			return nil, "direct_selection"
		case "PASS", "PASS-RULE", "REJECT", "REJECT-DROP":
			return nil, "route_unknown"
		}
		if group == "GLOBAL" && member.Now != s.primary {
			return nil, "route_unknown"
		}
		path = append(path, group)
		group = member.Now
	}
	return append(path, group), ""
}

type pathResult struct {
	latency    int
	ip, reason string
	checked    time.Time
}

func probePath(ctx context.Context, s *session) pathResult {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	before, reason := s.selectedRoute(ctx)
	if reason != "" {
		return pathResult{reason: reason, checked: time.Now().UTC()}
	}
	latency, ip, checked := measurePath(ctx, s)
	// Negative evidence can be just as stale as a positive reply. Never
	// restart a newly selected line based on failures of its predecessor.
	after, reason := s.selectedRoute(ctx)
	if reason != "" {
		return pathResult{reason: reason, checked: checked}
	}
	if !slices.Equal(before, after) {
		return pathResult{reason: "route_changed", checked: checked}
	}
	return pathResult{latency: latency, ip: ip, checked: checked}
}
