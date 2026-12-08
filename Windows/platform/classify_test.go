package platform

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestOverlappingTUNPredicates(t *testing.T) {
	p := []TUNPredicate{
		{"PROCESS-NAME", "Editor.exe"},
		{"PROCESS-PATH", `C:\Suite\Editor.exe`},
		{"PROCESS-NAME-WILDCARD", "Edit*.exe"},
		{"PROCESS-PATH-REGEX", `^C:\\Suite\\(Editor|Viewer)\.exe$`},
	}
	classes, e := TUNClasses(p)
	if e != nil {
		t.Fatal(e)
	}
	for _, want := range [][]int{{0, 1, 2, 3}, {0, 1, 2}, {0, 2}, {2, 3}, {3}, {}} {
		var first []int
		for _, class := range classes {
			hit := true
			for _, index := range class {
				if !slices.Contains(want, index) {
					hit = false
					break
				}
			}
			if hit {
				first = class
				break
			}
		}
		if !slices.Equal(first, want) {
			t.Fatalf("flags %v routed as %v", want, first)
		}
	}
	policy := TUNPolicy{Predicates: p}
	for i := range classes {
		policy.Ports = append(policy.Ports, 12000+i)
	}
	r := tunRequest{Port: 11001, DNSPort: 11002, Policy: policy}
	b, e := r.config()
	if e != nil {
		t.Fatal(e)
	}
	var cfg struct {
		Rules     []string
		Providers map[string]map[string]any `json:"rule-providers"`
		Proxies   []struct {
			Server string
			Port   int
		}
	}
	if e = json.Unmarshal(b, &cfg); e != nil {
		t.Fatal(e)
	}
	if cfg.Rules[0] != "AND,((RULE-SET,p0),(RULE-SET,p1),(RULE-SET,p2),(RULE-SET,p3)),app-0" || cfg.Rules[len(classes)] != "MATCH,desktop" {
		t.Fatal(cfg.Rules)
	}
	for _, v := range cfg.Providers {
		if len(v) != 3 || v["type"] != "inline" || v["behavior"] != "classical" {
			t.Fatalf("unsafe provider %v", v)
		}
	}
	for i, v := range cfg.Proxies {
		if v.Server != "127.0.0.1" || i > 0 && v.Port != policy.Ports[i-1] {
			t.Fatal(v)
		}
	}
	r.Policy.Ports[0] = r.Port
	if _, e = r.config(); e == nil {
		t.Fatal("accepted shared listener")
	}
}

func TestTUNPredicateBounds(t *testing.T) {
	for _, v := range []string{`^(chrome|edge)[0-9]+\.exe$`, `.*Code.*`, `(?i)^(foo|bar)\.exe$`, `^A{1,3}B$`, `^C:\\Program Files\\[^\\]+\\Editor\.exe$`} {
		if _, e := (TUNPredicate{"PROCESS-PATH-REGEX", v}).rule(); e != nil {
			t.Errorf("rejected %q: %v", v, e)
		}
	}
	for _, v := range []string{`^(a+)+$`, `^(a|aa)+$`, `(?=x)`, `^(foo)\1$`, strings.Repeat("a", 513)} {
		if _, e := (TUNPredicate{"PROCESS-NAME-REGEX", v}).rule(); e == nil {
			t.Errorf("accepted %q", v)
		}
	}
	for _, p := range []TUNPredicate{{"RULE-SET", "x"}, {"PROCESS-PATH", "a,b"}, {"PROCESS-NAME", "bad\nrule"}} {
		if _, e := TUNClasses([]TUNPredicate{p}); e == nil {
			t.Fatal(p)
		}
	}
	var many []TUNPredicate
	for _, c := range "ABCDEFG" {
		many = append(many, TUNPredicate{"PROCESS-NAME-WILDCARD", string(c) + "*"})
	}
	if _, e := TUNClasses(many); e == nil {
		t.Fatal("accepted unrepresentable class count")
	}
}
