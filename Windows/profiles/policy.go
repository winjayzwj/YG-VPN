package profiles

import (
	"errors"
	"fmt"
	"strings"
)

// PolicySnapshot is the offline part of a Clash policy. External rule sets need
// their original subscription; the UI can report their count before saving.
type PolicySnapshot struct {
	Rules           []string `json:"rules"`
	SkippedRuleSets int      `json:"skippedRuleSets"`
}

// ImportPolicy resolves an exported Clash policy's group targets to the currently
// selected YG node. It reads no provider files and never contacts a controller.
func ImportPolicy(raw []byte) (PolicySnapshot, error) {
	var result PolicySnapshot
	v, e := yamlValue(raw)
	if e != nil {
		return result, e
	}
	doc, ok := v.(obj)
	if !ok {
		return result, errors.New("expected a Clash policy mapping")
	}
	lines, e := texts(doc["rules"], 20000)
	if e != nil {
		return result, e
	}
	proxies, e := maps(doc["proxies"], 1000)
	if e != nil {
		return result, e
	}
	groups, e := maps(doc["proxy-groups"], 200)
	if e != nil {
		return result, e
	}
	d := newData()
	d.node = true
	for _, p := range proxies {
		name := str(p, "name")
		if !validName(name) {
			return result, errors.New("invalid policy proxy name")
		}
		switch str(p, "type") {
		case "direct":
			d.names[name] = "DIRECT"
		case "reject":
			d.names[name] = "REJECT"
		default:
			d.names[name] = "YG"
		}
	}
	byName := map[string]obj{}
	for _, g := range groups {
		name := str(g, "name")
		if !validName(name) || byName[name] != nil || d.names[name] != "" {
			return result, errors.New("invalid or duplicate policy group")
		}
		byName[name] = g
	}
	visiting := map[string]bool{}
	var resolve func(string) (string, error)
	resolve = func(name string) (string, error) {
		if target, ok := d.target(name); ok {
			return target, nil
		}
		g := byName[name]
		if g == nil {
			return "YG", nil
		}
		if visiting[name] {
			return "", errors.New("cycle in imported policy groups")
		}
		visiting[name] = true
		defer delete(visiting, name)
		ss, e := texts(g["proxies"], 4096)
		if e != nil {
			return "", e
		}
		use, e := texts(g["use"], 200)
		if e != nil {
			return "", e
		}
		dynamic := len(use) > 0 || g["include-all"] == true || g["include-all-providers"] == true || g["include-all-proxies"] == true
		target := ""
		for _, n := range ss {
			v, e := resolve(n)
			if e != nil {
				return "", e
			}
			if target == "" {
				target = v
			} else if target != v {
				target = "YG"
			}
			if in(str(g, "type"), "select selector") {
				break
			}
		}
		if target == "" || dynamic && !in(str(g, "type"), "select selector") {
			target = "YG"
		}
		d.names[name] = target
		return target, nil
	}
	for n := range byName {
		if _, e := resolve(n); e != nil {
			return result, e
		}
	}
	for i, line := range lines {
		f := strings.Split(line, ",")
		kind := strings.ToUpper(strings.TrimSpace(f[0]))
		if kind == "RULE-SET" {
			result.SkippedRuleSets++
			continue
		}
		if len(f) < 2 {
			return PolicySnapshot{}, fmt.Errorf("invalid policy rule %d", i+1)
		}
		pos := 2
		if in(kind, "AND OR NOT DOMAIN-REGEX PROCESS-NAME-REGEX PROCESS-PATH-REGEX FINAL MATCH") {
			pos = len(f) - 1
		}
		if pos >= len(f) {
			return PolicySnapshot{}, fmt.Errorf("invalid policy rule %d", i+1)
		}
		target := strings.TrimSpace(f[pos])
		if !validName(target) {
			return PolicySnapshot{}, errors.New("invalid policy target")
		}
		if _, ok := d.target(target); !ok {
			d.names[target] = "YG"
		}
		r, e := d.rule(line)
		if e != nil {
			return PolicySnapshot{}, fmt.Errorf("policy rule %d: %w", i+1, e)
		}
		result.Rules = append(result.Rules, r)
	}
	if len(result.Rules) == 0 {
		return result, errors.New("Clash policy contains no executable offline rules")
	}
	return result, nil
}
