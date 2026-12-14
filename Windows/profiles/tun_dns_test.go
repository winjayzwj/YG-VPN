package profiles

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestTUNNoPublicPlainDNS(t *testing.T) {
	for _, group := range []string{"Route", "自动选择", "A&B", "group=x", "RULES", "with # and %"} {
		t.Run(group, func(t *testing.T) {
			o := DefaultOptions()
			o.TunEnabled = true
			raw := fmt.Sprintf("proxies: [{name: node1, type: socks5, server: example.org, port: 443}]\nproxy-groups: [{name: %q, type: select, proxies: [node1]}]\nrules: [MATCH,DIRECT]\n", group)
			raw = strings.ReplaceAll(raw, "[MATCH,DIRECT]", "['MATCH,DIRECT']")
			r, cfg := compileOK(t, raw, o)
			dns := cfg["dns"].(obj)
			for _, k := range []string{"nameserver", "default-nameserver", "direct-nameserver", "proxy-server-nameserver"} {
				list := anyStrings(dns[k])
				if len(list) == 0 {
					t.Fatal("absent", k)
				}
				for _, s := range list {
					u, err := url.Parse(s)
					if err != nil || u.Scheme != "https" || u.Path != "/dns-query" || !netip.MustParseAddr(u.Hostname()).Is4() {
						t.Fatalf("unsafe %s %q", k, s)
					}
					if k == "nameserver" {
						if u.Fragment == "" || strings.ContainsAny(u.Fragment, "&=") || u.Fragment == "RULES" {
							t.Fatalf("invalid route fragment %q", u.Fragment)
						}
						if u.Fragment != r.PrimaryGroup {
							ok := false
							for _, v := range cfg["proxy-groups"].([]any) {
								g := v.(obj)
								if g["name"] == u.Fragment && g["hidden"] == true && len(anyStrings(g["proxies"])) == 1 && anyStrings(g["proxies"])[0] == r.PrimaryGroup {
									ok = true
								}
							}
							if !ok {
								t.Fatal("unbound DNS route")
							}
						}
					} else if u.Fragment != "" {
						t.Fatal("recursive bootstrap or direct lookup")
					}
				}
			}
			for key := range dns["nameserver-policy"].(obj) {
				if !strings.HasPrefix(key, "+.") {
					t.Errorf("unexpected system exception %q", key)
				}
			}
		})
	}
}

func TestTUNFailClosedGroupsAndUDP(t *testing.T) {
	for _, tun := range []bool{false, true} {
		o := DefaultOptions()
		o.TunEnabled = tun
		o.Rules = nil
		raw := yamlNode + `
proxy-groups:
  - {name: Route, type: select, proxies: [Nested, DIRECT], disable-udp: true}
  - {name: Nested, type: select, proxies: [n], exclude-filter: "^n$"}
rules: ['DST-PORT,53,DIRECT','DST-PORT,443,Route','IP-CIDR,198.51.100.0/24,Route,no-resolve','MATCH,Route']`
		r, cfg := compileOK(t, raw, o)
		for _, g := range cfg["proxy-groups"].([]any) {
			if (g.(obj)["empty-fallback"] == "REJECT") != tun {
				t.Errorf("TUN=%t: unsafe or unexpected empty fallback", tun)
			}
		}
		// The pinned YG core handles unsupported UDP on the first match.
		// Repeating predicates here would also override a selected PASS.
		for _, rule := range r.Rules {
			if strings.HasPrefix(rule, "AND,((NETWORK,UDP),(") || rule == "NETWORK,UDP,REJECT" {
				t.Fatalf("duplicate UDP predicate %s", rule)
			}
		}
		if !slices.Equal(r.Rules, anyStrings(cfg["rules"])) {
			t.Error("TUN ingress and main routing differ")
		}
		if tun {
			dns := cfg["dns"].(obj)
			for suffix := range dns["nameserver-policy"].(obj) {
				if !slices.Contains(anyStrings(dns["fake-ip-filter"]), suffix) {
					t.Error("local suffix has inconsistent depth", suffix)
				}
			}
		}
	}
}
