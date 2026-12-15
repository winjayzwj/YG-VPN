package profiles

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestPropertyTunnelDNSRoute(t *testing.T) {
	for _, group := range []string{"Route", "自动选择", "A&B", "group=x", "RULES", "with # and %", "%26", "节点=A&B", "a/b+c", "🌐"} {
		raw := fmt.Sprintf("proxies: [{name: node1, type: socks5, server: example.org, port: 443}]\nproxy-groups: [{name: %q, type: select, proxies: [node1]}]\nrules: ['MATCH,DIRECT']\n", group)
		for _, mode := range []string{"rule", "global", "direct"} {
			for _, tun := range []bool{false, true} {
				o := DefaultOptions()
				o.Mode, o.TunEnabled = mode, tun
				r, cfg := compileOK(t, raw, o)
				dns := cfg["dns"].(obj)
				if !tun {
					if !slices.Equal(anyStrings(dns["nameserver"]), []string{"223.5.5.5", "119.29.29.29"}) {
						t.Fatal("local resolver changed", group, mode)
					}
					continue
				}
				route := r.PrimaryGroup
				if mode == "direct" {
					route = ""
				} else if strings.ContainsAny(route, "&=") || route == "RULES" {
					route = "YG"
					if !slices.ContainsFunc(cfg["proxy-groups"].([]any), func(item any) bool {
						g := item.(obj)
						return g["name"] == route && g["hidden"] == true && slices.Equal(anyStrings(g["proxies"]), []string{r.PrimaryGroup})
					}) {
						t.Fatal("unbound DNS route", group)
					}
				}
				for _, k := range []string{"nameserver", "default-nameserver", "direct-nameserver", "proxy-server-nameserver"} {
					want := ""
					if k == "nameserver" {
						want = route
					}
					list := anyStrings(dns[k])
					if len(list) != 2 {
						t.Fatal("missing resolver", k)
					}
					for _, s := range list {
						u, err := url.Parse(s)
						if err != nil || u.Scheme != "https" || u.Path != "/dns-query" || !netip.MustParseAddr(u.Hostname()).Is4() || u.Fragment != want {
							t.Fatalf("unsafe %s for %q/%s: %q", k, group, mode, s)
						}
					}
				}
				for _, k := range []string{"nameserver-policy", "proxy-server-nameserver-policy"} {
					p := dns[k].(obj)
					if len(p) != 4 {
						t.Fatal("unexpected DNS exception", k)
					}
					for _, zone := range []string{"+.lan", "+.local", "+.home.arpa", "+.internal"} {
						if !slices.Equal(anyStrings(p[zone]), []string{"system"}) {
							t.Fatal(k, zone)
						}
					}
				}
			}
		}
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
