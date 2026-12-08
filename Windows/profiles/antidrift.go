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
	if trimmed == "" || isVirtualActionName(trimmed) {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, kw := range airportInfoKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return airportQuotaRatioRegex.MatchString(trimmed) ||
		airportQuotaPipePrefixRegex.MatchString(trimmed) ||
		airportExpireDateRegex.MatchString(trimmed)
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

func demoteAirportInfoProxies(members []string, groupNames map[string]bool) []string {
	real := make([]string, 0, len(members))
	var info []string
	seen := make(map[string]bool, len(members))
	for _, m := range members {
		if seen[m] {
			continue
		}
		seen[m] = true
		if !groupNames[m] && !isVirtualActionName(m) && IsAirportInfoProxyName(m) {
			info = append(info, m)
		} else {
			real = append(real, m)
		}
	}
	if len(real) == 0 {
		return append([]string(nil), members...)
	}
	return append(real, info...)
}

func moveMemberToFront(target string, members []string, groupNames map[string]bool) []string {
	base := demoteAirportInfoProxies(members, groupNames)
	out := make([]string, 0, len(base)+1)
	out = append(out, target)
	for _, m := range base {
		if m != target {
			out = append(out, m)
		}
	}
	return out
}

func wouldCreateGroupCycle(group, candidate string, chosenFirstByGroup map[string]string) bool {
	if group == candidate {
		return true
	}
	cursor := candidate
	visited := map[string]bool{group: true}
	for cursor != "" {
		if visited[cursor] {
			return true
		}
		visited[cursor] = true
		cursor = chosenFirstByGroup[cursor]
	}
	return false
}

// applyAntiDriftGroupOrder reorders select group members in the AST so that:
//   - saved selections are pinned first;
//   - airport status/quota pseudo-nodes are demoted to the end;
//   - unselected Google/YouTube/Scholar/AI groups align with the primary (or
//     explicitly selected Google) group without creating group reference cycles.
func (d *profileData) applyAntiDriftGroupOrder(primaryGroup string, savedGroupSelections map[string]string) {
	if len(d.groups) == 0 {
		return
	}
	allGroupNames := make(map[string]bool, len(d.groups))
	groupIdxByName := make(map[string]int, len(d.groups))
	for i, g := range d.groups {
		n := str(g, "name")
		allGroupNames[n] = true
		groupIdxByName[n] = i
	}
	allStaticProxyNames := make(map[string]bool, len(d.proxies))
	for _, p := range d.proxies {
		allStaticProxyNames[str(p, "name")] = true
	}
	// Map normalized group names back to any original subscription name so callers
	// passing either original or normalized keys in SavedGroupSelections work.
	origByNorm := make(map[string]string, len(d.names))
	for orig, norm := range d.names {
		if orig != norm {
			origByNorm[norm] = orig
		}
	}

	dynamicPreview := make([][]string, len(d.groups))
	hasDynamicInclude := make([]bool, len(d.groups))
	for i, g := range d.groups {
		if g["include-all"] == true || g["include-all-proxies"] == true {
			hasDynamicInclude[i] = true
			accept := previewFilter(g)
			for _, p := range d.proxies {
				if accept(p) {
					dynamicPreview[i] = append(dynamicPreview[i], str(p, "name"))
				}
			}
		}
	}

	isValidStaticTarget := func(target string, idx int) bool {
		g := d.groups[idx]
		gName := str(g, "name")
		if target == "" || target == gName {
			return false
		}
		explicit, _ := g["proxies"].([]string)
		if slices.Contains(explicit, target) {
			return true
		}
		if hasDynamicInclude[idx] && slices.Contains(dynamicPreview[idx], target) &&
			(allStaticProxyNames[target] || allGroupNames[target] || isVirtualActionName(target)) {
			return true
		}
		return false
	}

	firstRealDynamicCandidate := func(idx int) string {
		if !hasDynamicInclude[idx] || len(dynamicPreview[idx]) == 0 {
			return ""
		}
		gName := str(d.groups[idx], "name")
		hasInfo := false
		for _, m := range dynamicPreview[idx] {
			if !allGroupNames[m] && !isVirtualActionName(m) && IsAirportInfoProxyName(m) {
				hasInfo = true
				break
			}
		}
		if !hasInfo {
			return ""
		}
		for _, m := range dynamicPreview[idx] {
			if m != gName && (allStaticProxyNames[m] || allGroupNames[m]) && !IsAirportInfoProxyName(m) {
				return m
			}
		}
		return ""
	}

	chosenFirstByGroup := make(map[string]string, len(d.groups))
	for i, g := range d.groups {
		gName := str(g, "name")
		explicit, _ := g["proxies"].([]string)
		demoted := demoteAirportInfoProxies(explicit, allGroupNames)
		if len(demoted) > 0 {
			chosenFirstByGroup[gName] = demoted[0]
			continue
		}
		for _, m := range dynamicPreview[i] {
			if !IsAirportInfoProxyName(m) {
				chosenFirstByGroup[gName] = m
				break
			}
		}
	}

	resolveSaved := func(idx int) string {
		if len(savedGroupSelections) == 0 {
			return ""
		}
		gName := str(d.groups[idx], "name")
		raw := strings.TrimSpace(savedGroupSelections[gName])
		if raw == "" {
			if orig := origByNorm[gName]; orig != "" {
				raw = strings.TrimSpace(savedGroupSelections[orig])
			}
		}
		if raw == "" {
			return ""
		}
		if isValidStaticTarget(raw, idx) && !wouldCreateGroupCycle(gName, raw, chosenFirstByGroup) {
			return raw
		}
		if mapped, ok := d.target(raw); ok && isValidStaticTarget(mapped, idx) && !wouldCreateGroupCycle(gName, mapped, chosenFirstByGroup) {
			return mapped
		}
		return ""
	}

	applyChoice := func(idx int, preferred string) {
		g := d.groups[idx]
		gName := str(g, "name")
		explicit, _ := g["proxies"].([]string)
		if preferred != "" {
			g["proxies"] = moveMemberToFront(preferred, explicit, allGroupNames)
			chosenFirstByGroup[gName] = preferred
			return
		}
		if len(explicit) > 0 {
			demoted := demoteAirportInfoProxies(explicit, allGroupNames)
			if !slices.Equal(demoted, explicit) {
				g["proxies"] = demoted
			}
			chosenFirstByGroup[gName] = demoted[0]
		} else if fallbackReal := firstRealDynamicCandidate(idx); fallbackReal != "" {
			g["proxies"] = []string{fallbackReal}
			chosenFirstByGroup[gName] = fallbackReal
		}
	}

	pickAligned := func(idx int, candidates []string) string {
		gName := str(d.groups[idx], "name")
		for _, candidate := range candidates {
			if candidate == "" || isVirtualActionName(candidate) || IsAirportInfoProxyName(candidate) {
				continue
			}
			if isValidStaticTarget(candidate, idx) && !wouldCreateGroupCycle(gName, candidate, chosenFirstByGroup) {
				return candidate
			}
		}
		return ""
	}

	isSelect := func(idx int) bool {
		return str(d.groups[idx], "type") == "select"
	}

	processed := make(map[int]bool, len(d.groups))
	googleGroup := d.electGoogleAuthGroup()

	// Phase 1: Primary group first so downstream Google/AI/YouTube/Scholar groups align with it.
	var primaryEffectiveFirst string
	if primaryIdx, ok := groupIdxByName[primaryGroup]; ok {
		if isSelect(primaryIdx) {
			applyChoice(primaryIdx, resolveSaved(primaryIdx))
			processed[primaryIdx] = true
		}
		primaryEffectiveFirst = chosenFirstByGroup[primaryGroup]
	}

	// Phase 2: Dedicated Google group (when distinct from primaryGroup).
	googleHasExplicitSelection := false
	var googleEffectiveFirst string
	if googleGroup != "" && googleGroup != primaryGroup {
		if googleIdx, ok := groupIdxByName[googleGroup]; ok {
			if isSelect(googleIdx) {
				if saved := resolveSaved(googleIdx); saved != "" {
					applyChoice(googleIdx, saved)
					googleHasExplicitSelection = true
				} else {
					aligned := pickAligned(googleIdx, []string{primaryGroup, primaryEffectiveFirst})
					applyChoice(googleIdx, aligned)
				}
				processed[googleIdx] = true
			}
			googleEffectiveFirst = chosenFirstByGroup[googleGroup]
		}
	}

	// Phase 3: Remaining select groups.
	for idx, g := range d.groups {
		if processed[idx] || !isSelect(idx) {
			continue
		}
		gName := str(g, "name")
		if saved := resolveSaved(idx); saved != "" {
			applyChoice(idx, saved)
			continue
		}
		if isGoogleEcosystemGroupName(gName) {
			var candidates []string
			if googleGroup != "" && googleHasExplicitSelection && isStrictGoogleAccountGroupName(gName) {
				candidates = []string{googleGroup, googleEffectiveFirst, primaryGroup, primaryEffectiveFirst}
			} else {
				candidates = []string{primaryGroup, primaryEffectiveFirst, googleGroup}
			}
			applyChoice(idx, pickAligned(idx, candidates))
		} else {
			applyChoice(idx, "")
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
		explicit, _ := g["proxies"].([]string)
		use, _ := g["use"].([]string)
		r.groupMeta[str(g, "name")] = groupMeta{
			explicit:      append([]string(nil), explicit...),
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
						explicit, _ := texts(g["proxies"], 4096)
						use, _ := texts(g["use"], 200)
						snap.groupMeta[str(g, "name")] = groupMeta{
							explicit:      explicit,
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
	for name, info := range r.GroupDetails {
		snap.groupMeta[name] = groupMeta{explicit: info.All}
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
func SubscriptionUpdateRequiresReconnect(prev, next Result, savedSelections, liveSelections map[string]string) bool {
	if prev.PrimaryGroup == "" || next.PrimaryGroup == "" || prev.PrimaryGroup != next.PrimaryGroup {
		return true
	}
	if prev.Format != "" && next.Format != "" && prev.Format != next.Format {
		return true
	}
	if !slices.Equal(prev.Rules, next.Rules) {
		return true
	}

	oldSnap := extractSnapshot(prev)
	newSnap := extractSnapshot(next)
	if oldSnap.ruleProvidersDigest != newSnap.ruleProvidersDigest {
		return true
	}
	providersChanged := oldSnap.proxyProvidersDigest != newSnap.proxyProvidersDigest

	oldStaticProxySet := make(map[string]bool, len(prev.Proxies)+len(oldSnap.proxyDigests))
	for _, n := range prev.Proxies {
		oldStaticProxySet[n] = true
	}
	for n := range oldSnap.proxyDigests {
		oldStaticProxySet[n] = true
	}
	newStaticProxySet := make(map[string]bool, len(next.Proxies)+len(newSnap.proxyDigests))
	for _, n := range next.Proxies {
		newStaticProxySet[n] = true
	}
	for n := range newSnap.proxyDigests {
		newStaticProxySet[n] = true
	}

	isStaticProxyUnchanged := func(proxyName string) bool {
		if oldSnap.hasDigests && newSnap.hasDigests {
			h1, ok1 := oldSnap.proxyDigests[proxyName]
			h2, ok2 := newSnap.proxyDigests[proxyName]
			return ok1 && ok2 && h1 == h2
		}
		if !oldStaticProxySet[proxyName] || !newStaticProxySet[proxyName] {
			return false
		}
		t1, ok1 := prev.ProxyTypes[proxyName]
		t2, ok2 := next.ProxyTypes[proxyName]
		if ok1 || ok2 {
			return ok1 && ok2 && t1 == t2
		}
		return true
	}

	groupContainsMember := func(groupName, member string) bool {
		info, ok := next.GroupDetails[groupName]
		if !ok {
			return false
		}
		if slices.Contains(info.All, member) {
			return true
		}
		meta := newSnap.groupMeta[groupName]
		if slices.Contains(meta.explicit, member) {
			return true
		}
		if meta.includeAll {
			_, isNewGroup := next.GroupDetails[member]
			return newStaticProxySet[member] || isNewGroup || isVirtualActionName(member)
		}
		return false
	}

	firstNonInfoMember := func(info GroupInfo) string {
		for _, m := range info.All {
			if _, isGroup := prev.GroupDetails[m]; isGroup || isVirtualActionName(m) || !IsAirportInfoProxyName(m) {
				return m
			}
		}
		if len(info.All) > 0 {
			return info.All[0]
		}
		return ""
	}

	effectiveSelections := make(map[string]string, len(savedSelections)+len(liveSelections))
	for g, p := range savedSelections {
		if g != "" {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				effectiveSelections[g] = trimmed
			}
		}
	}
	for g, p := range liveSelections {
		if g != "" {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				effectiveSelections[g] = trimmed
			}
		}
	}

	var queue []string
	queued := map[string]bool{}
	enqueueGroup := func(name string) {
		if name == "" || queued[name] {
			return
		}
		if _, ok := prev.GroupDetails[name]; !ok {
			return
		}
		queued[name] = true
		queue = append(queue, name)
	}

	enqueueGroup(prev.PrimaryGroup)
	if googleGroup := ElectGoogleAuthGroupName(prev.Groups, prev.GroupDetails); googleGroup != "" {
		enqueueGroup(googleGroup)
	}
	for gName := range effectiveSelections {
		enqueueGroup(gName)
	}
	for _, gName := range prev.Groups {
		if isGoogleEcosystemGroupName(gName) {
			enqueueGroup(gName)
		}
	}
	// Fallback when prev.Groups was omitted in manually constructed Results.
	if len(prev.Groups) == 0 {
		for gName := range prev.GroupDetails {
			if isGoogleEcosystemGroupName(gName) {
				enqueueGroup(gName)
			}
		}
	}

	for cursor := 0; cursor < len(queue); cursor++ {
		groupName := queue[cursor]
		oldInfo, ok := prev.GroupDetails[groupName]
		if !ok {
			continue
		}
		newInfo, ok := next.GroupDetails[groupName]
		if !ok {
			return true
		}
		oldType := normalizeGroupType(oldInfo.Type)
		newType := normalizeGroupType(newInfo.Type)
		if oldType != newType {
			return true
		}
		oldMeta := oldSnap.groupMeta[groupName]

		if oldType == "select" {
			activeTarget := effectiveSelections[groupName]
			if activeTarget == "" {
				activeTarget = firstNonInfoMember(oldInfo)
			}
			if activeTarget == "" {
				if (oldMeta.usesProviders || oldMeta.includeAll) && providersChanged {
					return true
				}
				continue
			}
			if isVirtualActionName(activeTarget) {
				if !groupContainsMember(groupName, activeTarget) {
					return true
				}
				continue
			}
			if _, isOldGroup := prev.GroupDetails[activeTarget]; isOldGroup {
				if !groupContainsMember(groupName, activeTarget) {
					return true
				}
				enqueueGroup(activeTarget)
				continue
			}
			if oldStaticProxySet[activeTarget] {
				if IsAirportInfoProxyName(activeTarget) && effectiveSelections[groupName] == "" {
					continue
				}
				if !groupContainsMember(groupName, activeTarget) || !isStaticProxyUnchanged(activeTarget) {
					return true
				}
				continue
			}
			// Dynamic member supplied by proxy-providers.
			if providersChanged {
				return true
			}
			continue
		}

		// Automatic strategy group (fallback / url-test / load-balance / smart / relay).
		if (oldMeta.usesProviders || oldMeta.includeAll) && providersChanged {
			return true
		}
		if oldType != "relay" {
			if liveNow := strings.TrimSpace(liveSelections[groupName]); liveNow != "" {
				if isVirtualActionName(liveNow) {
					if !groupContainsMember(groupName, liveNow) {
						return true
					}
				} else if _, isOldGroup := prev.GroupDetails[liveNow]; isOldGroup {
					if !groupContainsMember(groupName, liveNow) {
						return true
					}
					enqueueGroup(liveNow)
				} else if oldStaticProxySet[liveNow] {
					if !groupContainsMember(groupName, liveNow) || !isStaticProxyUnchanged(liveNow) {
						return true
					}
				} else if providersChanged {
					return true
				}
				continue
			}
		}

		var oldRealMembers []string
		for _, member := range oldInfo.All {
			if _, isOldGroup := prev.GroupDetails[member]; isOldGroup || isVirtualActionName(member) || !IsAirportInfoProxyName(member) {
				oldRealMembers = append(oldRealMembers, member)
			}
		}
		if oldType == "relay" {
			var newRealMembers []string
			for _, member := range newInfo.All {
				if _, isNewGroup := next.GroupDetails[member]; isNewGroup || isVirtualActionName(member) || !IsAirportInfoProxyName(member) {
					newRealMembers = append(newRealMembers, member)
				}
			}
			if !slices.Equal(oldRealMembers, newRealMembers) {
				return true
			}
		}
		for _, member := range oldRealMembers {
			if isVirtualActionName(member) {
				if !groupContainsMember(groupName, member) {
					return true
				}
			} else if _, isOldGroup := prev.GroupDetails[member]; isOldGroup {
				if !groupContainsMember(groupName, member) {
					return true
				}
				enqueueGroup(member)
			} else if oldStaticProxySet[member] {
				if !groupContainsMember(groupName, member) || !isStaticProxyUnchanged(member) {
					return true
				}
			}
		}
	}

	return false
}
