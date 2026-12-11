package profiles

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func TestPropertyIsDirectControlHost(t *testing.T) {
	proxyHosts := []string{
		"", "   ", "vpn.zelya.ai", "VPN.ZELYA.AI", " [vpn.zelya.ai] ",
		"workers.dev", "yg-vpn.juvymark1.workers.dev", "SUB.WORKERS.DEV",
	}
	for _, h := range proxyHosts {
		if isDirectControlHost(h) {
			t.Fatalf("isDirectControlHost(%q) = true, want false", h)
		}
	}
	directHosts := []string{
		"control.example.org", "cp.internal.test", "198.51.100.10", "my-zelya.ai", "vpn.zelya.ai.example.com",
	}
	for _, h := range directHosts {
		if !isDirectControlHost(h) {
			t.Fatalf("isDirectControlHost(%q) = false, want true", h)
		}
	}

	o := DefaultOptions()
	o.ControlPlaneURL = "https://vpn.zelya.ai"
	r, cfg := compileOK(t, yamlNode, o)
	for _, rule := range r.Rules {
		if strings.Contains(strings.ToLower(rule), "vpn.zelya.ai") {
			t.Fatalf("vpn.zelya.ai must not be forced DIRECT when connected: %v", r.Rules)
		}
	}
	dnsCfg, _ := cfg["dns"].(obj)
	filters, _ := dnsCfg["fake-ip-filter"].([]any)
	for _, item := range filters {
		if s, _ := item.(string); strings.EqualFold(s, "vpn.zelya.ai") {
			t.Fatalf("vpn.zelya.ai must not be added to fake-ip-filter: %v", filters)
		}
	}
}

func TestPropertyFakeIPFilterIncludesWireGuardPeers(t *testing.T) {
	raw := `
proxies:
  - name: wg-domain
    type: wireguard
    server: entry.example.net
    port: 51820
    ip: 10.0.0.2
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    peers:
      - server: peer-hop.example.net
        port: 51820
        public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
        allowed-ips: ["0.0.0.0/0"]
`
	_, cfg := compileOK(t, raw, DefaultOptions())
	dnsCfg, _ := cfg["dns"].(obj)
	rawFilters, _ := dnsCfg["fake-ip-filter"].([]any)
	var filters []string
	for _, f := range rawFilters {
		if s, ok := f.(string); ok {
			filters = append(filters, s)
		}
	}
	if !slices.Contains(filters, "entry.example.net") || !slices.Contains(filters, "peer-hop.example.net") {
		t.Fatalf("fake-ip-filter missing wireguard server/peer hostnames: %v", filters)
	}
}

func TestPropertyAntiDriftAcyclicIdempotentAndDemotion(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261209, 42))
	infoNames := []string{
		"剩余流量：88.5 GB",
		"套餐到期：2026-12-31",
		"Traffic Reset: 5 days left",
		"官网地址：example.com",
	}
	groupNamesPool := []string{"节点选择", "Google", "YouTube", "AI", "Scholar", "Media", "Fallback"}

	for trial := 0; trial < 80; trial++ {
		d := newData()
		realCount := 2 + rng.IntN(4)
		realNodes := make([]string, 0, realCount)
		for i := 0; i < realCount; i++ {
			name := fmt.Sprintf("HK-%d", i+1)
			realNodes = append(realNodes, name)
			d.proxies = append(d.proxies, obj{"name": name, "type": "socks5", "server": "example.org", "port": 1080 + i})
			d.names[name] = name
		}
		infoName := infoNames[rng.IntN(len(infoNames))]
		d.proxies = append(d.proxies, obj{"name": infoName, "type": "socks5", "server": "example.org", "port": 1099})
		d.names[infoName] = infoName

		gCount := 3 + rng.IntN(len(groupNamesPool)-2)
		gNames := append([]string(nil), groupNamesPool[:gCount]...)
		for i, gName := range gNames {
			d.names[gName] = gName
			// Build a DAG where later groups may reference earlier groups, plus info & real nodes.
			members := []string{infoName}
			for j := 0; j < i; j++ {
				if rng.IntN(2) == 0 {
					members = append(members, gNames[j])
				}
			}
			perm := rng.Perm(len(realNodes))
			for _, idx := range perm {
				members = append(members, realNodes[idx])
			}
			d.groups = append(d.groups, obj{"name": gName, "type": "select", "proxies": members})
		}

		saved := map[string]string{}
		for _, gName := range gNames {
			if rng.IntN(3) == 0 {
				saved[gName] = realNodes[rng.IntN(len(realNodes))]
			}
		}

		d.applyAntiDriftGroupOrder(gNames[0], saved)
		if err := d.checkCycles(); err != nil {
			t.Fatalf("trial %d: anti-drift created cycle: %v", trial, err)
		}

		// Capture snapshot after first pass and verify idempotency.
		firstPass := make([][]string, len(d.groups))
		for i, g := range d.groups {
			ms := append([]string(nil), g["proxies"].([]string)...)
			firstPass[i] = ms
			if len(ms) > 0 && IsAirportInfoProxyName(ms[0]) && saved[str(g, "name")] != ms[0] {
				t.Fatalf("trial %d: group %q kept airport info node %q first: %v", trial, str(g, "name"), ms[0], ms)
			}
		}

		d.applyAntiDriftGroupOrder(gNames[0], saved)
		if err := d.checkCycles(); err != nil {
			t.Fatalf("trial %d: second pass created cycle: %v", trial, err)
		}
		for i, g := range d.groups {
			if !slices.Equal(firstPass[i], g["proxies"].([]string)) {
				t.Fatalf("trial %d: non-idempotent order for group %q: %v vs %v", trial, str(g, "name"), firstPass[i], g["proxies"])
			}
		}
	}
}

func TestPropertySubscriptionReconnectInvariant(t *testing.T) {
	baseYAML := func(infoLabel, unusedPort, activePort, extraRule string) string {
		return fmt.Sprintf(`
proxies:
  - {name: "%s", type: socks5, server: info.example.org, port: 1080}
  - {name: HK-Active, type: socks5, server: hk.example.org, port: %s}
  - {name: JP-Idle, type: socks5, server: jp.example.org, port: %s}
proxy-groups:
  - {name: Main, type: select, proxies: ["%s", HK-Active, JP-Idle]}
  - {name: Google, type: select, proxies: [Main, HK-Active, JP-Idle]}
rules:
  %s
  - MATCH,Main
`, infoLabel, activePort, unusedPort, infoLabel, extraRule)
	}

	opts := DefaultOptions()
	prev, err := Compile([]byte(baseYAML("剩余流量：100 GB", "1081", "1080", "- DOMAIN,a.example.com,Main")), opts)
	if err != nil {
		t.Fatal(err)
	}
	saved := map[string]string{"Main": "HK-Active"}

	// Changing only airport info node text or unselected proxy must not trigger reconnect.
	benign, err := Compile([]byte(baseYAML("剩余流量：99 GB", "2081", "1080", "- DOMAIN,a.example.com,Main")), opts)
	if err != nil {
		t.Fatal(err)
	}
	if SubscriptionUpdateRequiresReconnect(prev, benign, saved, saved) {
		t.Fatal("benign airport info / unselected proxy change unexpectedly required reconnect")
	}

	// Changing active proxy port must trigger reconnect.
	activeChanged, err := Compile([]byte(baseYAML("剩余流量：100 GB", "1081", "2080", "- DOMAIN,a.example.com,Main")), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !SubscriptionUpdateRequiresReconnect(prev, activeChanged, saved, saved) {
		t.Fatal("active proxy change failed to trigger reconnect")
	}

	// Changing routing rules must trigger reconnect.
	ruleChanged, err := Compile([]byte(baseYAML("剩余流量：100 GB", "1081", "1080", "- DOMAIN,b.example.com,Main")), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !SubscriptionUpdateRequiresReconnect(prev, ruleChanged, saved, saved) {
		t.Fatal("rule change failed to trigger reconnect")
	}
}

func TestPropertyTunClassicalCompatibleFuzz(t *testing.T) {
	rng := rand.New(rand.NewPCG(987654321, 1337))
	safeLeaves := []string{
		"DOMAIN,src.example.com",
		"DOMAIN-SUFFIX,process-name.example.org",
		"DOMAIN-KEYWORD,src",
		"IP-CIDR,1.1.1.0/24,no-resolve",
		"DST-PORT,443",
	}
	unsafeLeaves := []string{
		"SRC-IP-CIDR,192.168.1.0/24",
		"SRC-PORT,12345",
		"PROCESS-NAME,chrome.exe",
		"PROCESS-PATH,C:\\Windows\\notepad.exe",
		"IP-CIDR,10.0.0.0/8,src",
		"GEOIP,CN,no-resolve,src",
	}

	for i := 0; i < 200; i++ {
		a := safeLeaves[rng.IntN(len(safeLeaves))]
		b := safeLeaves[rng.IntN(len(safeLeaves))]
		safeRule := fmt.Sprintf("AND,((%s),(%s))", a, b)
		if !tunClassicalCompatible(safeRule) {
			t.Fatalf("safe classical rule rejected: %q", safeRule)
		}

		bad := unsafeLeaves[rng.IntN(len(unsafeLeaves))]
		if tunClassicalCompatible(bad) {
			t.Fatalf("unsafe leaf accepted: %q", bad)
		}
		nestedBad := fmt.Sprintf("OR,((%s),(NOT,((%s))))", a, bad)
		if tunClassicalCompatible(nestedBad) {
			t.Fatalf("unsafe nested rule accepted: %q", nestedBad)
		}
	}
}

func TestValidateProviderLongTextLine(t *testing.T) {
	// Line longer than bufio.Scanner's default 64 KiB token limit (commented header + valid rule).
	longComment := "#" + strings.Repeat("a", 80<<10) + "\nexample.com\n"
	data, count, err := validateProvider(providerSource{Kind: "rule", Format: "text", Behavior: "domain"}, []byte(longComment))
	if err != nil || count != 1 || len(data) == 0 {
		t.Fatalf("expected long text provider line to succeed, got count=%d err=%v", count, err)
	}
}

func TestPropertyDNSResiliencePolicyAndFastURLTest(t *testing.T) {
	wantPolicyDomains := []string{
		"*.local",
		"*.internal",
		"*.home.arpa",
		"captive.apple.com",
		"connectivitycheck.gstatic.com",
		"+.msftconnecttest.com",
		"+.msftncsi.com",
	}
	wantDoH := []string{
		"223.5.5.5",
		"119.29.29.29",
		"system",
		"https://223.5.5.5/dns-query",
		"https://1.12.12.12/dns-query",
	}
	cases := []struct {
		name              string
		controlURL        string
		expectPolicyHost  string
		forbidPolicyHosts []string
	}{
		{
			name:              "primary_control_plane_not_in_policy",
			controlURL:        "https://vpn.zelya.ai",
			forbidPolicyHosts: []string{"vpn.zelya.ai"},
		},
		{
			name:              "workers_dev_not_in_policy",
			controlURL:        "https://yg-vpn.juvymark1.workers.dev",
			forbidPolicyHosts: []string{"yg-vpn.juvymark1.workers.dev"},
		},
		{
			name:             "private_domain_added_to_system_policy",
			controlURL:       "https://cp.corp.example.net",
			expectPolicyHost: "cp.corp.example.net",
		},
		{
			name:              "ip_literal_not_added_to_system_policy",
			controlURL:        "https://198.51.100.10",
			forbidPolicyHosts: []string{"198.51.100.10"},
		},
	}

	multiBundle := `{"id":"n-multi","wireGuardConfig":` + fmt.Sprintf("%q", fixtureWG) + `,"extraProxiesYAML":"  - {name: Hy2, type: socks5, server: hy2.example.org, port: 443}"}`
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := DefaultOptions()
			o.ControlPlaneURL = tc.controlURL
			_, cfg := compileOK(t, multiBundle, o)

			dnsCfg, _ := cfg["dns"].(obj)
			policy, _ := dnsCfg["nameserver-policy"].(obj)
			for _, domain := range wantPolicyDomains {
				if !slices.Equal(anyStrings(policy[domain]), []string{"system"}) {
					t.Fatalf("nameserver-policy[%q] = %v, want [system]", domain, policy[domain])
				}
			}
			if tc.expectPolicyHost != "" && !slices.Equal(anyStrings(policy[tc.expectPolicyHost]), []string{"system"}) {
				t.Fatalf("private control host %q missing from nameserver-policy: %+v", tc.expectPolicyHost, policy)
			}
			for _, h := range tc.forbidPolicyHosts {
				if policy[h] != nil {
					t.Fatalf("forbidden host %q appeared in nameserver-policy: %+v", h, policy)
				}
			}
			for _, field := range []string{"proxy-server-nameserver", "direct-nameserver"} {
				if !slices.Equal(anyStrings(dnsCfg[field]), wantDoH) {
					t.Fatalf("dns.%s = %v, want %v", field, dnsCfg[field], wantDoH)
				}
			}
			filters := anyStrings(dnsCfg["fake-ip-filter"])
			for _, required := range []string{"*.internal", "*.home.arpa", "+.push.apple.com"} {
				if !slices.Contains(filters, required) {
					t.Fatalf("fake-ip-filter missing %q: %v", required, filters)
				}
			}

			groups, _ := cfg["proxy-groups"].([]any)
			if len(groups) != 1 {
				t.Fatalf("expected 1 YG group, got %d", len(groups))
			}
			yg := groups[0].(obj)
			if yg["type"] != "url-test" || yg["interval"] != 30 || yg["expected-status"] != "204" || yg["max-failed-times"] != 2 || yg["tolerance"] != 80 || yg["timeout"] != 3000 || yg["lazy"] != false {
				t.Fatalf("unexpected url-test parameters: %+v", yg)
			}
		})
	}
}
