package profiles

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/dlclark/regexp2"
)

// Compile with the pinned core's Unicode and lookaround semantics.
func (d *profileData) matcher(raw string) func(string) bool {
	if raw == "" {
		return nil
	}
	var patterns []*regexp2.Regexp
	for part := range strings.SplitSeq(raw, "\x60") {
		re, err := regexp2.Compile(part, regexp2.None)
		if err != nil {
			d.filterErr = errors.New("策略组正则表达式无效")
			return nil
		}
		re.MatchTimeout = 50 * time.Millisecond
		patterns = append(patterns, re)
	}
	return func(name string) bool {
		for _, re := range patterns {
			match, err := re.MatchString(name)
			if err != nil {
				d.filterErr = errors.New("策略组过滤超时，已保留原配置")
				return false
			}
			if match {
				return true
			}
		}
		return false
	}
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

func (d *profileData) previewFilter(g obj) func(obj) bool {
	include := d.matcher(str(g, "filter"))
	exclude := d.matcher(str(g, "exclude-filter"))
	var types []string
	if raw := str(g, "exclude-type"); raw != "" {
		types = strings.Split(raw, "|")
	}
	return func(p obj) bool {
		if d.filterErr != nil {
			return false
		}
		n := str(p, "name")
		if include != nil && !include(n) {
			return false
		}
		if exclude != nil && exclude(n) {
			return false
		}
		if len(types) == 0 {
			return true
		}
		kind := str(p, "type")
		if g["type"] != "inline" {
			switch kind {
			case "select":
				kind = "Selector"
			case "url-test", "smart":
				kind = "URLTest"
			case "load-balance":
				kind = "LoadBalance"
			case "REJECT-DROP":
				kind = "RejectDrop"
			case "PASS-RULE":
				kind = "PassRule"
			case "ss":
				kind = "Shadowsocks"
			case "ssr":
				kind = "ShadowsocksR"
			case "gost-relay":
				kind = "GostRelay"
			}
		}
		return !slices.ContainsFunc(types, func(t string) bool { return strings.EqualFold(t, kind) })
	}
}

// Mihomo applies group exclusions to explicit members, but not the include filter.
func (d *profileData) explicitMembers(g obj) []string {
	members, _ := g["proxies"].([]string)
	if len(members) == 0 || g["exclude-type"] == nil && g["exclude-filter"] == nil {
		return members
	}
	accept := d.previewFilter(obj{"exclude-type": g["exclude-type"], "exclude-filter": g["exclude-filter"]})
	if d.byName == nil {
		d.byName = make(map[string]obj, len(d.proxies)+len(d.groups))
		for _, list := range [][]obj{d.proxies, d.groups} {
			for _, item := range list {
				d.byName[str(item, "name")] = item
			}
		}
	}
	return slices.DeleteFunc(slices.Clone(members), func(name string) bool {
		item := d.byName[name]
		if item == nil {
			item = obj{"name": name, "type": name}
		}
		return !accept(item)
	})
}

type candidates struct {
	names   []string
	first   string
	hasInfo bool
}

// Cache only within this compilation. All static proxy names are unique.
func (d *profileData) dynamicMembers(g obj) candidates {
	if g["include-all"] != true && g["include-all-proxies"] != true {
		return candidates{}
	}
	key := [3]string{str(g, "filter"), str(g, "exclude-filter"), str(g, "exclude-type")}
	if view, ok := d.views[key]; ok {
		return view
	}
	if d.views == nil {
		d.views = make(map[[3]string]candidates)
	}
	accept := d.previewFilter(g)
	view := candidates{}
	for _, p := range d.proxies {
		if accept(p) {
			n := str(p, "name")
			view.names = append(view.names, n)
			if IsAirportInfoProxyName(n) {
				view.hasInfo = true
			} else if view.first == "" {
				view.first = n
			}
		}
	}
	d.views[key] = view
	return view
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
		accept := d.previewFilter(src)
		for _, p := range ps {
			if accept(p) {
				localProviders[name] = append(localProviders[name], p)
				r.ProxyTypes[str(p, "name")] = str(p, "type")
			}
		}
	}
	for _, g := range d.groups {
		ss := d.explicitMembers(g)
		hidden, _ := g["hidden"].(bool)
		info := GroupInfo{Type: str(g, "type"), All: append([]string{}, ss...), Hidden: hidden}
		nodes := d.dynamicMembers(g).names
		use, _ := g["use"].([]string)
		if g["include-all"] == true || g["include-all-providers"] == true {
			use = names
		}
		if len(ss) == 0 && len(use) == 0 {
			info.All = append(info.All, nodes...)
		} else if len(nodes)+len(use) > 0 {
			seen := make(map[string]bool, len(ss)+len(nodes))
			for _, s := range ss {
				seen[s] = true
			}
			add := func(n string) {
				if !seen[n] {
					seen[n] = true
					info.All = append(info.All, n)
				}
			}
			for _, n := range nodes {
				add(n)
			}
			if len(use) > 0 {
				accept := d.previewFilter(g)
				for _, name := range use {
					for _, p := range localProviders[name] {
						if accept(p) {
							add(str(p, "name"))
						}
					}
				}
			}
		}
		if len(info.All) > 0 {
			info.Now = info.All[0]
		}
		r.GroupDetails[str(g, "name")] = info
	}
}
