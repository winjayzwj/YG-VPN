package profiles

import (
	"regexp"
	"slices"
	"strings"
	"sync"
)

type cachedRegexp struct {
	re  *regexp.Regexp
	err error
}

var (
	regexCache      sync.Map
	regexCacheCount int
	regexCacheMu    sync.Mutex
)

func compileCachedRegex(pattern string) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, nil
	}
	if v, ok := regexCache.Load(pattern); ok {
		c := v.(cachedRegexp)
		return c.re, c.err
	}
	re, err := regexp.Compile(pattern)
	regexCacheMu.Lock()
	if regexCacheCount >= 512 {
		regexCache.Clear()
		regexCacheCount = 0
	}
	if _, loaded := regexCache.LoadOrStore(pattern, cachedRegexp{re: re, err: err}); !loaded {
		regexCacheCount++
	}
	regexCacheMu.Unlock()
	return re, err
}

type GroupInfo struct {
	Type   string   `json:"type"`
	All    []string `json:"all"`
	Now    string   `json:"now"`
	Hidden bool     `json:"hidden"`
}

func sortedKeys(m obj) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func previewFilter(g obj) func(obj) bool {
	incPattern := str(g, "filter")
	excPattern := str(g, "exclude-filter")
	include, ie := compileCachedRegex(incPattern)
	exclude, ee := compileCachedRegex(excPattern)
	var types []string
	if raw := str(g, "exclude-type"); raw != "" {
		types = strings.Split(raw, "|")
	}
	return func(p obj) bool {
		// Mihomo can use regex constructs outside Go's regexp grammar. Leave the
		// corresponding dynamic membership to the controller in that case.
		if ie != nil || ee != nil {
			return false
		}
		n := str(p, "name")
		if include != nil && !include.MatchString(n) {
			return false
		}
		if exclude != nil && exclude.MatchString(n) {
			return false
		}
		return len(types) == 0 || !slices.Contains(types, str(p, "type"))
	}
}
func (d *profileData) populateGroups(r *Result) {
	r.GroupDetails = make(map[string]GroupInfo, len(d.groups))
	r.ProxyTypes = map[string]string{}
	for _, p := range d.proxies {
		r.ProxyTypes[str(p, "name")] = str(p, "type")
	}
	localProviders := map[string][]obj{}
	names := sortedKeys(d.providers)
	for _, name := range names {
		src := d.providers[name].(obj)
		if str(src, "type") != "inline" {
			continue
		}
		ps, _ := maps(src["payload"], 1000)
		accept := previewFilter(src)
		for _, p := range ps {
			if accept(p) {
				localProviders[name] = append(localProviders[name], p)
				r.ProxyTypes[str(p, "name")] = str(p, "type")
			}
		}
	}
	for _, g := range d.groups {
		ss, _ := g["proxies"].([]string)
		hidden, _ := g["hidden"].(bool)
		info := GroupInfo{Type: str(g, "type"), All: append([]string{}, ss...), Hidden: hidden}
		seen := map[string]bool{}
		for _, s := range ss {
			seen[s] = true
		}
		accept := previewFilter(g)
		appendNodes := func(ps []obj) {
			for _, p := range ps {
				n := str(p, "name")
				if !seen[n] && accept(p) {
					info.All = append(info.All, n)
					seen[n] = true
				}
			}
		}
		if g["include-all"] == true || g["include-all-proxies"] == true {
			appendNodes(d.proxies)
		}
		use, _ := g["use"].([]string)
		if g["include-all"] == true || g["include-all-providers"] == true {
			use = names
		}
		for _, n := range use {
			appendNodes(localProviders[n])
		}
		if len(info.All) > 0 {
			info.Now = info.All[0]
		}
		r.GroupDetails[str(g, "name")] = info
	}
}
