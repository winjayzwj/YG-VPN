package profiles

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

const probeURL = "http://www.gstatic.com/generate_204"

func (d *profileData) subscription(doc obj, opts Options, r *Result) error {
	ps, e := maps(doc["proxies"], 1000)
	if e != nil {
		return e
	}
	if e = d.addProxies(ps); e != nil {
		return e
	}
	d.providers, e = providers(doc["proxy-providers"], "proxy", opts, r)
	if e != nil {
		return e
	}
	d.ruleProviders, e = providers(doc["rule-providers"], "rule", opts, r)
	if e != nil {
		return e
	}
	if len(d.proxies)+len(d.providers) == 0 {
		return errors.New("subscription contains no usable proxies or proxy providers")
	}
	d.groups, e = maps(doc["proxy-groups"], 200)
	if e != nil {
		return e
	}
	generated := len(d.groups) == 0
	if generated {
		groupName := "Proxies"
		for i := 2; d.used[strings.ToUpper(groupName)]; i++ {
			groupName = fmt.Sprintf("Proxies-%d", i)
		}
		g := obj{"name": groupName, "type": "select"}
		var members []any
		for _, p := range d.proxies {
			members = append(members, p["name"])
		}
		if len(members) > 0 {
			g["proxies"] = members
		}
		if len(d.providers) > 0 {
			g["include-all-providers"] = true
		}
		d.groups = []obj{g}
	}
	for _, g := range d.groups {
		n, e := d.name(str(g, "name"))
		if e != nil {
			return e
		}
		g["name"] = n
	}
	for i, g := range d.groups {
		if e := d.group(g, generated); e != nil {
			return fmt.Errorf("proxy group %d: %w", i+1, e)
		}
	}
	if e := d.resolveDialers(); e != nil {
		return e
	}
	lines, e := texts(doc["rules"], 20000)
	if e != nil {
		return e
	}
	for i, line := range lines {
		rule, e := d.rule(line)
		if e != nil {
			return fmt.Errorf("subscription rule %d: %w", i+1, e)
		}
		d.rules = append(d.rules, rule)
	}
	r.PrimaryGroup = d.primary()
	d.applyAntiDriftGroupOrder(r.PrimaryGroup, opts.SavedGroupSelections)
	return nil
}
func providers(raw any, kind string, opts Options, r *Result) (obj, error) {
	out := obj{}
	if raw == nil {
		return out, nil
	}
	entries, ok := raw.(obj)
	if !ok || len(entries) > 200 {
		return nil, errors.New("invalid providers mapping")
	}
	for name, raw := range entries {
		m, ok := raw.(obj)
		if !ok || !validName(name) || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
			return nil, errors.New("invalid provider")
		}
		t := str(m, "type")
		if t != "http" && t != "inline" {
			return nil, errors.New("only HTTPS and inline providers are supported")
		}
		for k := range m {
			if !in(k, "type url path interval size-limit proxy header health-check behavior format payload filter exclude-filter exclude-type") {
				return nil, errors.New("unsupported provider option")
			}
		}
		if m["proxy"] != nil && m["proxy"] != "DIRECT" {
			return nil, errors.New("downloading providers through a named proxy is unsupported")
		}
		delete(m, "proxy")
		var headers http.Header
		if v, ok := m["header"]; ok {
			if t != "http" {
				return nil, errors.New("headers need an HTTP provider")
			}
			if e := checkHeaders(v); e != nil {
				return nil, e
			}
			headers = make(http.Header)
			for k, val := range v.(obj) {
				if in(strings.ToLower(k), "host proxy-authorization proxy-connection connection transfer-encoding content-length upgrade te trailer accept-encoding") {
					return nil, errors.New("unsupported provider request header")
				}
				if s, ok := val.(string); ok {
					headers.Set(k, s)
				} else {
					vals, _ := texts(val, 32)
					for _, s := range vals {
						headers.Add(k, s)
					}
				}
			}
			delete(m, "header")
		}
		for _, key := range []string{"filter", "exclude-filter", "exclude-type"} {
			if v, exists := m[key]; exists {
				if s, ok := v.(string); !ok || !cleanText(s, 8192) {
					return nil, errors.New("invalid provider filter")
				}
			}
		}
		if kind == "proxy" && (m["format"] != nil || m["behavior"] != nil) {
			return nil, errors.New("unexpected proxy provider format or behavior")
		}
		if kind == "rule" {
			if m["behavior"] == nil {
				m["behavior"] = "classical"
			}
			if !in(str(m, "behavior"), "classical ipcidr domain") {
				return nil, errors.New("invalid rule provider behavior")
			}
			if f := str(m, "format"); m["format"] != nil && (!in(f, "yaml mrs text") || f == "mrs" && str(m, "behavior") == "classical") {
				return nil, errors.New("invalid rule provider format")
			}
		}
		if n, exists := m["interval"]; exists {
			secs, ok := integer(n)
			if !ok || secs < 60 || secs > 604800 {
				return nil, errors.New("provider update interval outside 60–604800 seconds")
			}
			m["interval"] = secs
		}
		if n, exists := m["size-limit"]; exists {
			size, ok := integer(n)
			if !ok || size <= 0 || size > maxProviderBytes {
				return nil, errors.New("invalid provider size limit")
			}
		}
		if hc, exists := m["health-check"]; exists {
			h, ok := hc.(obj)
			if !ok {
				return nil, errors.New("invalid provider health-check")
			}
			for k, v := range h {
				switch k {
				case "url":
					if _, e := webURL(str(h, k), false); e != nil {
						return nil, e
					}
				case "enable", "lazy":
					if _, ok := v.(bool); !ok {
						return nil, errors.New("invalid health-check switch")
					}
				case "interval", "timeout":
					n, ok := integer(v)
					if !ok || n < 1 || n > 86400 {
						return nil, errors.New("invalid health-check time")
					}
				case "expected-status":
					if !scalar(v) {
						return nil, errors.New("invalid health-check status")
					}
				default:
					return nil, errors.New("unsupported provider health-check option")
				}
			}
		}
		delete(m, "path")
		if t == "inline" {
			if _, exists := m["url"]; exists {
				return nil, errors.New("unexpected inline provider URL")
			}
			if kind == "proxy" {
				items, e := maps(m["payload"], 1000)
				if e != nil || len(items) == 0 {
					return nil, errors.New("invalid inline proxy provider payload")
				}
				for _, p := range items {
					if e := validateProxy(p); e != nil {
						return nil, e
					}
				}
			} else {
				lines, e := texts(m["payload"], 20000)
				if e != nil || len(lines) == 0 {
					return nil, errors.New("invalid inline rule provider payload")
				}
				if e := rulePayload(str(m, "behavior"), lines, opts.TunEnabled); e != nil {
					return nil, e
				}
			}
		} else {
			if _, ok := m["payload"]; ok {
				return nil, errors.New("HTTP provider cannot include an inline payload")
			}
			source := str(m, "url")
			if _, e := publicURL(source); e != nil {
				return nil, e
			}
			// Mihomo owns these cache files. Never use paths supplied by a subscription.
			digest := sha256.Sum256([]byte(opts.ProfileID + "\x00" + kind + "\x00" + name + "\x00" + source))
			key := fmt.Sprintf("%x", digest[:16])
			ext := str(m, "format")
			if ext == "" {
				ext = "yaml"
			}
			m["path"] = fmt.Sprintf("./providers/%s-%s.%s", kind, key, ext)
			// This inert loopback address fails closed until the engine activates the session.
			m["url"] = pendingURL(key)
			r.sources = append(r.sources, providerSource{Name: name, Key: key, URL: source, Kind: kind, Format: ext, Behavior: str(m, "behavior"), Headers: headers, Tun: opts.TunEnabled})
		}
		out[name] = m
	}
	return out, nil
}

func (d *profileData) group(g obj, generated bool) error {
	switch str(g, "type") {
	case "selector":
		g["type"] = "select"
	case "urltest":
		g["type"] = "url-test"
	case "loadbalance":
		g["type"] = "load-balance"
	}
	t := str(g, "type")
	if !in(t, "select url-test fallback load-balance smart relay") {
		return errors.New("unsupported group type")
	}
	for k, v := range g {
		switch k {
		case "name", "type":
		case "use", "proxies":
			ss, e := texts(v, 4096)
			if e != nil {
				return e
			}
			for i, s := range ss {
				if k == "use" {
					if d.providers[s] == nil {
						return errors.New("unknown proxy provider")
					}
				} else if !generated {
					n, ok := d.target(s)
					if !ok {
						return errors.New("unknown group member")
					}
					ss[i] = n
				}
			}
			g[k] = ss
		case "include-all", "include-all-proxies", "include-all-providers", "lazy", "disable-udp", "hidden":
			if _, ok := v.(bool); !ok {
				return errors.New("invalid group flag")
			}
		case "url", "icon":
			if _, e := webURL(str(g, k), false); e != nil {
				return e
			}
		case "interval", "timeout", "tolerance", "max-failed-times":
			n, ok := integer(v)
			if !ok || n < 0 || n > 86400 {
				return errors.New("invalid group timing")
			}
			g[k] = n
		case "strategy":
			if !in(str(g, k), "consistent-hashing round-robin sticky-sessions") {
				return errors.New("invalid load balance strategy")
			}
		case "filter", "exclude-filter", "exclude-type", "expected-status":
			if !scalar(v) {
				return errors.New("invalid group filter")
			}
		default:
			return errors.New("unsupported group option")
		}
	}
	pm, _ := g["proxies"].([]string)
	use, _ := g["use"].([]string)
	if len(pm)+len(use) == 0 && g["include-all"] != true && g["include-all-proxies"] != true && g["include-all-providers"] != true {
		if g["filter"] != nil || g["exclude-filter"] != nil {
			g["include-all-proxies"] = true
		} else {
			return errors.New("proxy group has no members")
		}
	}
	if in(t, "url-test fallback load-balance smart") {
		if g["url"] == nil {
			g["url"] = probeURL
		}
		if g["interval"] == nil {
			g["interval"] = 300
		}
	}
	return nil
}
func (d *profileData) checkCycles() error {
	edges := map[string][]string{}
	var dialers []obj
	for _, p := range d.proxies {
		if n := str(p, "dialer-proxy"); n != "" {
			edges[str(p, "name")] = []string{n}
			dialers = append(dialers, p)
		}
	}
	for _, g := range d.groups {
		name := str(g, "name")
		// The core sorts the full dependency graph before applying exclusions.
		ss, _ := g["proxies"].([]string)
		edges[name] = ss[:len(ss):len(ss)]
		if len(dialers) > 0 && (g["include-all"] == true || g["include-all-proxies"] == true) {
			accept := d.previewFilter(g)
			for _, p := range dialers {
				if accept(p) {
					edges[name] = append(edges[name], str(p, "name"))
				}
			}
		}
	}
	state := map[string]int{}
	var visit func(string) bool
	visit = func(n string) bool {
		if state[n] != 0 {
			return state[n] == 2
		}
		state[n] = 1
		for _, m := range edges[n] {
			if !visit(m) {
				return false
			}
		}
		state[n] = 2
		return true
	}
	for n := range edges {
		if !visit(n) {
			return errors.New("proxy or group reference cycle")
		}
	}
	return nil
}
func (d *profileData) primary() string {
	live := map[string]bool{}
	for _, g := range d.groups {
		n := str(g, "name")
		ss := d.explicitMembers(g)
		use, _ := g["use"].([]string)
		live[n] = len(use) > 0 || g["include-all"] == true || g["include-all-proxies"] == true || g["include-all-providers"] == true
		for _, s := range ss {
			if !in(s, "DIRECT REJECT REJECT-DROP PASS") {
				live[n] = true
			}
		}
	}
	for i := len(d.rules) - 1; i >= 0; i-- {
		if n, ok := strings.CutPrefix(d.rules[i], "MATCH,"); ok {
			if live[n] {
				return n
			}
			break
		}
	}
	first := ""
	for _, g := range d.groups {
		n := str(g, "name")
		if !live[n] || !in(str(g, "type"), "select url-test fallback smart") {
			continue
		}
		if first == "" {
			first = n
		}
		l := strings.ToLower(n)
		for _, word := range strings.Fields("proxy proxies 节点 选择 自动 手动 代理 兜底 漏网 主力 默认 fallback url-test select final auto") {
			if strings.Contains(l, word) {
				return n
			}
		}
	}
	if first != "" {
		return first
	}
	return str(d.groups[0], "name")
}

func (d *profileData) resolveDialers() error {
	for _, p := range d.proxies {
		if v, ok := p["dialer-proxy"]; ok {
			s, _ := v.(string)
			n, ok := d.target(s)
			if !ok && d.node && s == "YG-WG" {
				for _, p := range d.proxies {
					if str(p, "name") == s {
						n = s
						ok = true
						break
					}
				}
			}
			if !ok {
				return errors.New("unknown dialer-proxy")
			}
			if n == "DIRECT" {
				delete(p, "dialer-proxy")
			} else {
				p["dialer-proxy"] = n
			}
		}
	}
	return d.checkCycles()
}
