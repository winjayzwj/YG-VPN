package platform

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestIngressSourceClassesPreserveOverlaps(t *testing.T) {
	predicates := []TUNPredicate{
		{"SRC-PORT", "53/100-200"}, {"SRC-PORT", "150-250"},
		{"SRC-IP-CIDR", "10.0.0.0/8"}, {"SRC-IP-CIDR", "10.1.0.0/16"},
		{"SRC-IP-CIDR", "2001:db8::/32"}, {"PROCESS-NAME", "Editor.exe"},
	}
	classes, e := TUNClasses(predicates)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		name    string
		matches []int
	}{
		{"port 150 on 10.1.2.3 from Editor", []int{0, 1, 2, 3, 5}},
		{"port 200 on 10.2.2.3", []int{0, 1, 2}},
		{"port 201 on IPv6 from Editor", []int{1, 4, 5}},
		{"port 53 outside both address families' prefixes", []int{0}},
		{"other port on IPv6", []int{4}},
		{"no source or process match", nil},
	} {
		var first []int
		for _, class := range classes {
			if slices.ContainsFunc(class, func(i int) bool { return !slices.Contains(tc.matches, i) }) {
				continue
			}
			first = class
			break
		}
		if !slices.Equal(first, tc.matches) {
			t.Errorf("%s: routed as %v, want %v", tc.name, first, tc.matches)
		}
	}
	// An address cannot match independent IPv4/IPv6 prefixes, and matching
	// the narrower IPv4 prefix implies the broader one.
	for _, class := range classes {
		if slices.Contains(class, 3) && !slices.Contains(class, 2) || slices.Contains(class, 4) && slices.Contains(class, 2) {
			t.Fatalf("impossible source class %v", class)
		}
	}
}

func TestGeneratedSourcePredicates(t *testing.T) {
	request := tunRequest{Port: 10001, DNSPort: 10002, Policy: TUNPolicy{Predicates: []TUNPredicate{
		{"SRC-PORT", "65535,0/200-100"}, {"SRC-IP-CIDR", "2001:db8::1234/48"},
	}, Ports: []int{10003, 10004, 10005}}}
	b, e := request.config()
	if e != nil {
		t.Fatal(e)
	}
	var cfg struct {
		Providers map[string]struct{ Payload []string } `json:"rule-providers"`
	}
	if e = json.Unmarshal(b, &cfg); e != nil {
		t.Fatal(e)
	}
	if !slices.Equal(cfg.Providers["p0"].Payload, []string{"SRC-PORT,65535/0/200-100"}) || !slices.Equal(cfg.Providers["p1"].Payload, []string{"SRC-IP-CIDR,2001:db8::/48"}) {
		t.Fatal(cfg.Providers)
	}
	for _, p := range []TUNPredicate{
		{"SRC-PORT", "65536"}, {"SRC-PORT", "80-111-900"}, {"SRC-PORT", "53/443,DIRECT"},
		{"SRC-PORT", strings.Repeat("53/", 28) + "53"}, {"SRC-IP-CIDR", "10.0.0.0/33"},
		{"SRC-IP-CIDR", "10.0.0.0/8,src"}, {"GEOIP", "CN,src"}, {"RULE-SET", "rules,src"}, {"SRC-IP-ASN", "123"},
	} {
		if _, e = TUNClasses([]TUNPredicate{p}); e == nil {
			t.Errorf("accepted %+v", p)
		}
	}
	if _, e = TUNClasses([]TUNPredicate{{"SRC-PORT", "*"}}); e != nil {
		t.Fatal(e)
	}
}

func TestDistinctSourcePortsUseOneClassEach(t *testing.T) {
	var p []TUNPredicate
	for port := 1; port <= 64; port++ {
		p = append(p, TUNPredicate{"SRC-PORT", strconv.Itoa(port)})
	}
	classes, e := TUNClasses(p)
	if e != nil {
		t.Fatal(e)
	}
	if len(classes) != 64 {
		t.Fatalf("got %d classes for 64 disjoint ports", len(classes))
	}
}
