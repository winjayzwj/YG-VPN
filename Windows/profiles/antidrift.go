package profiles

import (
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

var (
	airportInfoKeywords = []string{
		"traffic reset", "expire date", "expired:", "expire:", "expiring",
		"next reset", "days left", "remaining traffic", "traffic remaining",
		"data remaining", "used traffic", "traffic used",
		"official site", "official website", "latest url", "update sub", "sub update",
		"剩余流量", "已用流量", "流量剩余", "流量重置", "下次重置", "距离重置",
		"重置流量", "重置剩余", "套餐到期", "到期时间", "过期时间", "有效期至",
		"账号到期", "订阅到期", "最新网址", "最新官网", "官网地址", "官方群组",
		"防失联", "更新订阅", "订阅更新", "联系客服", "官网通知",
		"到期", "官网",
	}
	airportQuotaRatioRegex      = regexp.MustCompile(`(?i)\b\d+(?:\.\d+)?\s*(?:[kmgt]?i?b|[kmgt])\s*[|/]\s*\d+(?:\.\d+)?\s*(?:[kmgt]?i?b|[kmgt])\b`)
	airportQuotaPipePrefixRegex = regexp.MustCompile(`(?i)(?:^|[\s:：|\[\(])\d+(?:\.\d+)?\s*(?:gb|tb|mb|g)\s*\|`)
	airportExpireDateRegex      = regexp.MustCompile(`(?i)\bexp(?:ire|ires|ired)?\s*[:：\-]?\s*\d{4}[-/.]\d{1,2}[-/.]\d{1,2}`)
	standaloneAIGroupRegex      = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])ai(?:$|[^a-z0-9])`)
)

// googleAuthSessionDomains lists login/OAuth domains pinned to one exit group
// via exact DOMAIN rules (never DOMAIN-SUFFIX on clients6.google.com, which
// would hijack AI-group endpoints such as alkalimakersuite-pa.clients6.google.com).
var googleAuthSessionDomains = []string{
	"accounts.google.com",
	"accounts.youtube.com",
	"oauth2.googleapis.com",
	"oauthaccountmanager.googleapis.com",
	"myaccount.google.com",
	"clients1.google.com",
	"clients2.google.com",
	"clients3.google.com",
	"clients4.google.com",
	"clients5.google.com",
	"clients6.google.com",
	"apis.google.com",
	"ssl.gstatic.com",
	"www.gstatic.com",
}

func isVirtualActionName(name string) bool {
	return in(strings.ToUpper(strings.TrimSpace(name)), "DIRECT REJECT REJECT-DROP PASS PASS-RULE COMPATIBLE GLOBAL")
}

// IsAirportInfoProxyName reports whether name looks like an airport status,
// quota, expiry or announcement pseudo-node rather than a real proxy node.
func IsAirportInfoProxyName(name string) bool {
	trimmed := strings.TrimSpace(name)
	lower := strings.ToLower(trimmed)
	for _, kw := range airportInfoKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return strings.ContainsAny(trimmed, "|/") && (airportQuotaRatioRegex.MatchString(trimmed) || airportQuotaPipePrefixRegex.MatchString(trimmed)) ||
		strings.Contains(lower, "exp") && airportExpireDateRegex.MatchString(trimmed)
}

func googleAuthSessionRules(target string) []string {
	if target == "" {
		return nil
	}
	out := make([]string, 0, len(googleAuthSessionDomains))
	for _, domain := range googleAuthSessionDomains {
		out = append(out, "DOMAIN,"+domain+","+target)
	}
	return out
}

func normalizedGroupText(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' || (r >= 0x4E00 && r <= 0x9FFF) {
			b.WriteRune(r)
		}
	}
	return strings.ToLower(strings.TrimSpace(b.String()))
}

func electGoogleAuthGroupFromNames(routable []string) string {
	// Priority 1: exact normalized name "google" / "谷歌" / "谷歌服务".
	for _, name := range routable {
		switch normalizedGroupText(name) {
		case "google", "谷歌", "谷歌服务":
			return name
		}
	}
	// Priority 2: contains "google" / "谷歌" without sub-service or utility qualifiers.
	excludedTokens := []string{
		"voice", "fcm", "scholar", "pay", "gemini", "direct", "直连",
		"广告", "拦截", "adblock", "reject",
	}
	for _, name := range routable {
		lower := strings.ToLower(name)
		if !strings.Contains(lower, "google") && !strings.Contains(lower, "谷歌") {
			continue
		}
		if standaloneAIGroupRegex.MatchString(lower) {
			continue
		}
		excluded := false
		for _, tok := range excludedTokens {
			if strings.Contains(lower, tok) {
				excluded = true
				break
			}
		}
		if !excluded {
			return name
		}
	}
	return ""
}

// ElectGoogleAuthGroupName selects the dedicated Google proxy group from an
// ordered list of group names, excluding sub-service and utility groups such
// as Voice/FCM/Scholar/Pay/Gemini/AI/Direct/AdBlock. When details is provided,
// groups containing only built-in virtual actions are skipped. Returns "" when
// no dedicated Google group exists (callers fall back to PrimaryGroup).
func ElectGoogleAuthGroupName(groups []string, details map[string]GroupInfo) string {
	routable := make([]string, 0, len(groups))
	for _, name := range groups {
		if details != nil {
			if info, ok := details[name]; ok && len(info.All) > 0 {
				hasReal := false
				for _, m := range info.All {
					if trimmed := strings.TrimSpace(m); trimmed != "" && !isVirtualActionName(trimmed) {
						hasReal = true
						break
					}
				}
				if !hasReal {
					continue
				}
			}
		}
		routable = append(routable, name)
	}
	return electGoogleAuthGroupFromNames(routable)
}

func (d *profileData) electGoogleAuthGroup() string {
	routable := make([]string, 0, len(d.groups))
	for _, g := range d.groups {
		use, _ := g["use"].([]string)
		hasReal := len(use) > 0 || g["include-all"] == true || g["include-all-proxies"] == true || g["include-all-providers"] == true
		if !hasReal {
			ss, _ := g["proxies"].([]string)
			for _, m := range ss {
				if trimmed := strings.TrimSpace(m); trimmed != "" && !isVirtualActionName(trimmed) {
					hasReal = true
					break
				}
			}
		}
		if hasReal {
			routable = append(routable, str(g, "name"))
		}
	}
	return electGoogleAuthGroupFromNames(routable)
}

func isExcludedUtilityGroupName(lower string) bool {
	for _, tok := range []string{"广告", "拦截", "adblock", "reject"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	if (strings.Contains(lower, "直连") || strings.Contains(lower, "direct")) &&
		!strings.Contains(lower, "代理") && !strings.Contains(lower, "proxy") && !strings.Contains(lower, "google") {
		return true
	}
	return false
}

func isStrictGoogleAccountGroupName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" || isExcludedUtilityGroupName(lower) {
		return false
	}
	for _, tok := range []string{"google", "谷歌", "youtube", "油管", "scholar", "学术", "gemini", "gmail", "bard"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func isGoogleEcosystemGroupName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" || isExcludedUtilityGroupName(lower) {
		return false
	}
	if isStrictGoogleAccountGroupName(name) || standaloneAIGroupRegex.MatchString(lower) {
		return true
	}
	for _, tok := range []string{"aigc", "人工智能", "openai", "chatgpt", "claude", "anthropic"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

// Outdegree is at most one. More than len(first) hops implies a cycle.
func wouldCreateGroupCycle(group, n string, first map[string]string) bool {
	for steps := 0; n != ""; steps++ {
		if n == group || steps > len(first) {
			return true
		}
		n = first[n]
	}
	return false
}

// Pin saved members first, then align related groups in dependency order.
// Repeated subscription filters share one ordered view within this compilation.
func (d *profileData) applyAntiDriftGroupOrder(primary string, saved map[string]string) {
	if len(d.groups) == 0 {
		return
	}
	// Reordering may be invoked again on a modified in-memory profile.
	d.views, d.byName = nil, nil
	type group struct {
		raw      obj
		explicit []string
		excluded []string
		dynamic  candidates
	}
	groups := make(map[string]*group, len(d.groups))
	original := map[string]string{}
	for name, norm := range d.names {
		if name != norm {
			original[norm] = name
		}
	}
	for _, g := range d.groups {
		groups[str(g, "name")] = &group{raw: g}
	}
	first := map[string]string{}
	info := map[string]bool{}
	isInfo := func(name string) bool {
		if v, ok := info[name]; ok {
			return v
		}
		v := groups[name] == nil && IsAirportInfoProxyName(name)
		info[name] = v
		return v
	}
	for name, g := range groups {
		explicit := d.explicitMembers(g.raw)
		var real, notes []string
		seen := make(map[string]bool, len(explicit))
		for _, m := range explicit {
			if seen[m] {
				continue
			}
			seen[m] = true
			if isInfo(m) {
				notes = append(notes, m)
			} else {
				real = append(real, m)
			}
		}
		if all, _ := g.raw["proxies"].([]string); len(all) > len(explicit) {
			for _, member := range all {
				if !seen[member] {
					g.excluded = append(g.excluded, member)
				}
			}
		}
		g.explicit = explicit
		if len(real) > 0 {
			g.explicit = append(real, notes...)
		}
		g.dynamic = d.dynamicMembers(g.raw)
		if len(g.explicit) > 0 {
			first[name] = g.explicit[0]
		} else {
			first[name] = g.dynamic.first
		}
	}
	// Return true only when a saved choice actually won.
	choose := func(name string, align ...string) bool {
		g := groups[name]
		if g == nil || g.raw["type"] != "select" {
			return false
		}
		valid := func(n string) bool {
			if n == "" || !(slices.Contains(g.explicit, n) || slices.Contains(g.dynamic.names, n)) {
				return false
			}
			return !wouldCreateGroupCycle(name, n, first)
		}
		target := strings.TrimSpace(saved[name])
		if target == "" && original[name] != "" {
			target = strings.TrimSpace(saved[original[name]])
		}
		if !valid(target) {
			target, _ = d.target(target)
			if !valid(target) {
				target = ""
			}
		}
		pinned := target != ""
		if !pinned {
			for _, n := range align {
				if valid(n) && !isVirtualActionName(n) && !IsAirportInfoProxyName(n) {
					target = n
					break
				}
			}
		}
		if target == "" && len(g.explicit) == 0 && g.dynamic.hasInfo {
			target = g.dynamic.first
		}
		if target != "" {
			members := make([]string, 1, len(g.explicit)+1)
			members[0] = target
			for _, m := range g.explicit {
				if m != target {
					members = append(members, m)
				}
			}
			g.raw["proxies"] = append(members, g.excluded...)
			first[name] = target
		} else if len(g.explicit) > 0 {
			g.raw["proxies"] = append(g.explicit, g.excluded...)
		}
		return pinned
	}
	google := d.electGoogleAuthGroup()
	choose(primary)
	pinned := google != "" && google != primary && choose(google, primary, first[primary])
	for _, raw := range d.groups {
		name := str(raw, "name")
		if name == primary || name == google {
			continue
		}
		switch {
		case pinned && isStrictGoogleAccountGroupName(name):
			choose(name, google, first[google], primary, first[primary])
		case isGoogleEcosystemGroupName(name):
			choose(name, primary, first[primary], google)
		default:
			choose(name)
		}
	}
}

func stableDigest(v any) [32]byte {
	if v == nil {
		return [32]byte{}
	}
	if b, err := json.Marshal(v); err == nil {
		return sha256.Sum256(b)
	}
	b, _ := yaml.Marshal(v)
	return sha256.Sum256(b)
}

func (d *profileData) populateFingerprints(r *Result) {
	r.proxyDigests = make(map[string][32]byte, len(d.proxies))
	for _, p := range d.proxies {
		r.proxyDigests[str(p, "name")] = stableDigest(p)
	}
	r.groupMeta = make(map[string]groupMeta, len(d.groups))
	for _, g := range d.groups {
		use, _ := g["use"].([]string)
		r.groupMeta[str(g, "name")] = groupMeta{
			includeAll:    g["include-all"] == true || g["include-all-proxies"] == true,
			usesProviders: len(use) > 0 || g["include-all"] == true || g["include-all-providers"] == true,
		}
	}
	r.proxyProvidersDigest = providersDigest(d.providers, r.sources, "proxy")
	r.ruleProvidersDigest = providersDigest(d.ruleProviders, r.sources, "rule")
	r.fingerprintsReady = true
}

func providersDigest(declared obj, sources []providerSource, kind string) [32]byte {
	var matching []providerSource
	for _, s := range sources {
		if s.Kind == kind {
			matching = append(matching, s)
		}
	}
	if len(declared) == 0 && len(matching) == 0 {
		return [32]byte{}
	}
	normalized := make(obj, len(declared))
	for name, raw := range declared {
		m, ok := raw.(obj)
		if !ok {
			normalized[name] = raw
			continue
		}
		cp := make(obj, len(m))
		for k, v := range m {
			// Strip compile-time ProfileID-derived cache path and pending loopback URL;
			// upstream URL, headers, format and behavior are captured via matching sources.
			if k == "path" || k == "url" {
				continue
			}
			cp[k] = v
		}
		normalized[name] = cp
	}
	slices.SortFunc(matching, func(a, b providerSource) int {
		return strings.Compare(a.Name, b.Name)
	})
	type sourceFingerprint struct {
		Name, URL, Format, Behavior string
		Headers                     map[string][]string
	}
	fps := make([]sourceFingerprint, 0, len(matching))
	for _, s := range matching {
		fps = append(fps, sourceFingerprint{
			Name:     s.Name,
			URL:      s.URL,
			Format:   s.Format,
			Behavior: s.Behavior,
			Headers:  s.Headers,
		})
	}
	return stableDigest(obj{"declared": normalized, "sources": fps})
}

type reconnectSnapshot struct {
	proxyDigests         map[string][32]byte
	proxyProvidersDigest [32]byte
	ruleProvidersDigest  [32]byte
	groupMeta            map[string]groupMeta
	hasDigests           bool
}

func extractSnapshot(r Result) reconnectSnapshot {
	if r.fingerprintsReady {
		return reconnectSnapshot{
			proxyDigests:         r.proxyDigests,
			proxyProvidersDigest: r.proxyProvidersDigest,
			ruleProvidersDigest:  r.ruleProvidersDigest,
			groupMeta:            r.groupMeta,
			hasDigests:           true,
		}
	}
	snap := reconnectSnapshot{
		proxyDigests: map[string][32]byte{},
		groupMeta:    map[string]groupMeta{},
	}
	if len(r.Config) > 0 {
		if val, err := yamlValue(r.Config); err == nil {
			if cfg, ok := val.(obj); ok {
				if ps, err := maps(cfg["proxies"], 1000); err == nil {
					snap.hasDigests = true
					for _, p := range ps {
						snap.proxyDigests[str(p, "name")] = stableDigest(p)
					}
				}
				if gs, err := maps(cfg["proxy-groups"], 200); err == nil {
					for _, g := range gs {
						use, _ := texts(g["use"], 200)
						snap.groupMeta[str(g, "name")] = groupMeta{
							includeAll:    g["include-all"] == true || g["include-all-proxies"] == true,
							usesProviders: len(use) > 0 || g["include-all"] == true || g["include-all-providers"] == true,
						}
					}
				}
				if pp, ok := cfg["proxy-providers"].(obj); ok && len(pp) > 0 {
					snap.proxyProvidersDigest = stableDigest(pp)
				}
				if rp, ok := cfg["rule-providers"].(obj); ok && len(rp) > 0 {
					snap.ruleProvidersDigest = stableDigest(rp)
				}
				return snap
			}
		}
	}
	return snap
}

func normalizeGroupType(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "selector":
		return "select"
	case "urltest":
		return "url-test"
	case "loadbalance":
		return "load-balance"
	default:
		return strings.ToLower(strings.TrimSpace(t))
	}
}

// SubscriptionUpdateRequiresReconnect reports whether updating an active
// subscription from prev to next affects the user's currently active outbound
// chain, Google auth/ecosystem groups, or routing rules and thus requires
// reconnecting Mihomo. Pure airport status/quota pseudo-node text changes or
// additions/edits limited to unselected proxies return false.
func SubscriptionUpdateRequiresReconnect(prev, next Result, saved, live map[string]string) bool {
	if prev.PrimaryGroup == "" || prev.PrimaryGroup != next.PrimaryGroup || !slices.Equal(prev.Rules, next.Rules) ||
		prev.Format != "" && next.Format != "" && prev.Format != next.Format {
		return true
	}
	old, fresh := extractSnapshot(prev), extractSnapshot(next)
	if old.ruleProvidersDigest != fresh.ruleProvidersDigest {
		return true
	}
	providersChanged := old.proxyProvidersDigest != fresh.proxyProvidersDigest
	static := func(r Result, s reconnectSnapshot) map[string]bool {
		names := make(map[string]bool, len(r.Proxies))
		for _, n := range r.Proxies {
			names[n] = true
		}
		for n := range s.proxyDigests {
			names[n] = true
		}
		return names
	}
	prior, current := static(prev, old), static(next, fresh)
	unchanged := func(n string) bool {
		if old.hasDigests && fresh.hasDigests {
			a, ok := old.proxyDigests[n]
			b, found := fresh.proxyDigests[n]
			return ok && found && a == b
		}
		a, ok := prev.ProxyTypes[n]
		b, found := next.ProxyTypes[n]
		return current[n] && ok == found && a == b
	}
	real := func(r Result, m string) bool {
		_, group := r.GroupDetails[m]
		return group || !IsAirportInfoProxyName(m)
	}
	var queue []string
	seen := map[string]bool{}
	enqueue := func(n string) {
		if _, ok := prev.GroupDetails[n]; ok && n != "" && !seen[n] {
			seen[n] = true
			queue = append(queue, n)
		}
	}
	enqueue(prev.PrimaryGroup)
	enqueue(ElectGoogleAuthGroupName(prev.Groups, prev.GroupDetails))
	for _, m := range []map[string]string{saved, live} {
		for g, p := range m {
			if strings.TrimSpace(p) != "" {
				enqueue(g)
			}
		}
	}
	if len(prev.Groups) == 0 {
		for n := range prev.GroupDetails {
			if isGoogleEcosystemGroupName(n) {
				enqueue(n)
			}
		}
	} else {
		for _, n := range prev.Groups {
			if isGoogleEcosystemGroupName(n) {
				enqueue(n)
			}
		}
	}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		a := prev.GroupDetails[name]
		b, ok := next.GroupDetails[name]
		kind := normalizeGroupType(a.Type)
		if !ok || kind != normalizeGroupType(b.Type) || (len(a.All) == 0) != (len(b.All) == 0) {
			return true
		}
		meta := old.groupMeta[name]
		dynamicChanged := (meta.usesProviders || meta.includeAll) && providersChanged
		target := strings.TrimSpace(live[name])
		var members []string
		if kind == "select" {
			if target == "" {
				target = strings.TrimSpace(saved[name])
				// A removed choice cannot hide a later change to the actual
				// fallback. Remote-only provider members may be absent offline.
				if target != "" && !meta.usesProviders && !slices.Contains(a.All, target) {
					target = ""
				}
			}
			if target == "" {
				for _, m := range a.All {
					if real(prev, m) {
						target = m
						break
					}
				}
				if target == "" && len(a.All) > 0 {
					target = a.All[0]
					if prior[target] && !real(prev, target) {
						continue
					}
				}
			}
			if target == "" && dynamicChanged {
				return true
			}
		} else if dynamicChanged {
			return true
		}
		single := kind != "relay" && target != ""
		if single {
			members = []string{target}
		} else if kind != "select" {
			for _, m := range a.All {
				if real(prev, m) {
					members = append(members, m)
				}
			}
			if kind == "relay" {
				var chain []string
				for _, m := range b.All {
					if real(next, m) {
						chain = append(chain, m)
					}
				}
				if !slices.Equal(members, chain) {
					return true
				}
			}
		}
		// All already includes filtered static members. include-all is not
		// proof that a newly excluded proxy can still be selected.
		contains := func(m string) bool {
			return slices.Contains(b.All, m)
		}
		if len(members) > 1 {
			available := make(map[string]bool, len(b.All))
			for _, m := range b.All {
				available[m] = true
			}
			contains = func(m string) bool { return available[m] }
		}
		for _, m := range members {
			_, group := prev.GroupDetails[m]
			switch {
			case isVirtualActionName(m):
			case group:
				enqueue(m)
			case prior[m]:
				if !unchanged(m) {
					return true
				}
			default:
				if single && providersChanged {
					return true
				}
				continue
			}
			if !contains(m) {
				return true
			}
		}
	}
	return false
}
