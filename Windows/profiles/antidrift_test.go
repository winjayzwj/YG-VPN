package profiles

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func anyStrings(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func anyInts(v any) []int {
	items, _ := v.([]any)
	out := make([]int, 0, len(items))
	for _, item := range items {
		if n, ok := item.(int); ok {
			out = append(out, n)
		}
	}
	return out
}

func TestFastDNSSnifferTCPConcurrentAndSSHExclude(t *testing.T) {
	// Multi-protocol company node with SSH relay IPv4 literal + TUN enabled.
	b := obj{
		"id":              "node-fast",
		"name":            "Tokyo Multi",
		"wireGuardConfig": fixtureWG,
		"extraProxiesYAML": `  - {name: Hysteria2, type: socks5, server: hy2.example.org, port: 443}
  - {name: Reality, type: socks5, server: reality.example.org, port: 443}`,
		"relay": obj{"host": "203.0.113.10", "user": "wg", "port": 2222},
	}
	raw, _ := json.Marshal(b)
	o := DefaultOptions()
	o.TunEnabled = true
	o.BridgePort = 30111
	o.ControlPlaneURL = "https://vpn.zelya.ai"
	r, cfg := compileOK(t, string(raw), o)

	if cfg["mixed-port"] != 7897 {
		t.Fatalf("expected default mixed-port 7897, got %v", cfg["mixed-port"])
	}
	if cfg["tcp-concurrent"] != false {
		t.Fatalf("tcp-concurrent must be false, got %v", cfg["tcp-concurrent"])
	}
	if bytes.Contains(r.Config, []byte("YG-DNS-PROXY")) {
		t.Fatal("legacy YG-DNS-PROXY must not appear in compiled config")
	}

	// Verify multi-protocol YG group uses url-test with fast failover parameters.
	groups, _ := cfg["proxy-groups"].([]any)
	if len(groups) != 1 {
		t.Fatalf("expected 1 YG group, got %d", len(groups))
	}
	yg := groups[0].(obj)
	if yg["name"] != "YG" || yg["type"] != "url-test" || yg["url"] != probeURL ||
		yg["interval"] != 30 || yg["tolerance"] != 80 || yg["timeout"] != 3000 ||
		yg["expected-status"] != "204" || yg["max-failed-times"] != 2 || yg["lazy"] != false {
		t.Fatalf("unexpected YG url-test config: %+v", yg)
	}
	if !slices.Equal(anyStrings(yg["proxies"]), []string{"Hysteria2", "Reality", "YG-WG"}) {
		t.Fatalf("unexpected YG members: %v", yg["proxies"])
	}

	// Verify fast DNS config with system nameserver-policy and DoH fallback (no fallback/fallback-filter, ipv6=false).
	dnsCfg, _ := cfg["dns"].(obj)
	wantCN := []string{"223.5.5.5", "119.29.29.29"}
	wantCNFallback := []string{"223.5.5.5", "119.29.29.29", "system", "https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"}
	if dnsCfg["enable"] != true || dnsCfg["ipv6"] != false || dnsCfg["enhanced-mode"] != "fake-ip" || dnsCfg["fake-ip-range"] != "198.18.0.1/16" {
		t.Fatalf("unexpected dns header: %+v", dnsCfg)
	}
	for _, field := range []string{"default-nameserver", "nameserver"} {
		if !slices.Equal(anyStrings(dnsCfg[field]), wantCN) {
			t.Fatalf("dns.%s = %v, want %v", field, dnsCfg[field], wantCN)
		}
	}
	for _, field := range []string{"proxy-server-nameserver", "direct-nameserver"} {
		if !slices.Equal(anyStrings(dnsCfg[field]), wantCNFallback) {
			t.Fatalf("dns.%s = %v, want %v", field, dnsCfg[field], wantCNFallback)
		}
	}
	for _, forbidden := range []string{"fallback", "fallback-filter"} {
		if dnsCfg[forbidden] != nil {
			t.Fatalf("legacy dns.%s must be removed", forbidden)
		}
	}
	nsPolicy, _ := dnsCfg["nameserver-policy"].(obj)
	for _, domain := range []string{
		"*.local", "*.internal", "*.home.arpa",
		"captive.apple.com", "connectivitycheck.gstatic.com",
		"+.msftconnecttest.com", "+.msftncsi.com",
	} {
		if !slices.Equal(anyStrings(nsPolicy[domain]), []string{"system"}) {
			t.Fatalf("dns.nameserver-policy[%q] = %v, want [system]", domain, nsPolicy[domain])
		}
	}
	if nsPolicy["vpn.zelya.ai"] != nil {
		t.Fatalf("vpn.zelya.ai must not be forced into nameserver-policy: %+v", nsPolicy)
	}
	fakeIPFilters := anyStrings(dnsCfg["fake-ip-filter"])
	for _, reqFilter := range []string{"*.internal", "*.home.arpa", "+.push.apple.com", "hy2.example.org", "reality.example.org"} {
		if !slices.Contains(fakeIPFilters, reqFilter) {
			t.Fatalf("fake-ip-filter missing %q: %v", reqFilter, fakeIPFilters)
		}
	}
	if slices.Contains(fakeIPFilters, "vpn.zelya.ai") || slices.Contains(fakeIPFilters, "203.0.113.10") {
		t.Fatalf("unexpected fake-ip-filter: %v", fakeIPFilters)
	}

	// Verify sniffer block including HTTP/TLS/QUIC.
	sniffer, _ := cfg["sniffer"].(obj)
	if sniffer["enable"] != true || sniffer["force-dns-mapping"] != true || sniffer["parse-pure-ip"] != true {
		t.Fatalf("unexpected sniffer header: %+v", sniffer)
	}
	sniff, _ := sniffer["sniff"].(obj)
	httpSniff, _ := sniff["HTTP"].(obj)
	tlsSniff, _ := sniff["TLS"].(obj)
	quicSniff, _ := sniff["QUIC"].(obj)
	if !slices.Equal(anyInts(httpSniff["ports"]), []int{80, 443}) || httpSniff["override-destination"] != false {
		t.Fatalf("unexpected HTTP sniffer: %+v", httpSniff)
	}
	if !slices.Equal(anyInts(tlsSniff["ports"]), []int{443}) || tlsSniff["override-destination"] != true {
		t.Fatalf("unexpected TLS sniffer: %+v", tlsSniff)
	}
	if !slices.Equal(anyInts(quicSniff["ports"]), []int{443}) || quicSniff["override-destination"] != true {
		t.Fatalf("unexpected QUIC sniffer: %+v", quicSniff)
	}

	// Verify TUN excludes SSH relay IPv4 literal as /32.
	tunCfg, _ := cfg["tun"].(obj)
	if !slices.Equal(anyStrings(tunCfg["route-exclude-address"]), []string{"203.0.113.10/32"}) {
		t.Fatalf("expected SSH IPv4 /32 in route-exclude-address, got %v", tunCfg["route-exclude-address"])
	}

	// Also verify SSH relay IPv6 literal excludes as /128.
	b["relay"] = obj{"host": "2001:db8::99", "user": "wg"}
	rawV6, _ := json.Marshal(b)
	_, cfgV6 := compileOK(t, string(rawV6), o)
	if !slices.Equal(anyStrings(cfgV6["tun"].(obj)["route-exclude-address"]), []string{"2001:db8::99/128"}) {
		t.Fatalf("expected SSH IPv6 /128 in route-exclude-address, got %v", cfgV6["tun"].(obj)["route-exclude-address"])
	}
}

func TestSingleExtraNodeUsesSelectNotURLTest(t *testing.T) {
	b := obj{
		"name":             "Single Trojan",
		"extraProxiesYAML": `  - {name: Tokyo, type: socks5, server: jp.example.org, port: 1080}`,
	}
	raw, _ := json.Marshal(b)
	_, cfg := compileOK(t, string(raw), DefaultOptions())
	groups := cfg["proxy-groups"].([]any)
	if len(groups) != 1 || groups[0].(obj)["type"] != "select" {
		t.Fatalf("single non-WG node should bind via lightweight select, got %+v", groups)
	}
}

func TestControlHostWorkersDevNotForcedDirect(t *testing.T) {
	for _, tc := range []struct {
		name         string
		url          string
		expectDirect bool
		host         string
	}{
		{"workers.dev fallback", "https://yg-vpn.juvymark1.workers.dev", false, "yg-vpn.juvymark1.workers.dev"},
		{"uppercase workers.dev", "https://API.Example.WORKERS.DEV/v1", false, "api.example.workers.dev"},
		{"primary custom domain", "https://vpn.zelya.ai", false, "vpn.zelya.ai"},
		{"enterprise domain", "https://vpn.corp.example.net", true, "vpn.corp.example.net"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := DefaultOptions()
			o.ControlPlaneURL = tc.url
			r, cfg := compileOK(t, fixtureWG, o)
			directRule := "DOMAIN," + tc.host + ",DIRECT"
			hasDirect := slices.Contains(r.Rules, directRule)
			filters := anyStrings(cfg["dns"].(obj)["fake-ip-filter"])
			hasFilter := slices.Contains(filters, tc.host)
			nsPolicy, _ := cfg["dns"].(obj)["nameserver-policy"].(obj)
			hasSystemPolicy := slices.Equal(anyStrings(nsPolicy[tc.host]), []string{"system"})
			if hasDirect != tc.expectDirect || hasFilter != tc.expectDirect || hasSystemPolicy != tc.expectDirect {
				t.Fatalf("url=%s: hasDirect=%v hasFilter=%v hasSystemPolicy=%v want=%v (rules=%v filters=%v policy=%v)",
					tc.url, hasDirect, hasFilter, hasSystemPolicy, tc.expectDirect, r.Rules, filters, nsPolicy)
			}
		})
	}
}

func TestIsAirportInfoProxyName(t *testing.T) {
	infoNames := []string{
		"2.00 G | 500.00 G",
		"12.50GB / 500GB",
		"Traffic Reset：12 Days Left",
		"Expire Date: 2026-12-31",
		"Exp: 2026-08-01",
		"剩余流量：99.5 GB",
		"套餐到期：2026-12-31",
		"到期：2026-12-31",
		"官网：https://example.com",
		"防失联最新网址",
		"更新订阅提醒",
	}
	for _, name := range infoNames {
		if !IsAirportInfoProxyName(name) {
			t.Errorf("expected IsAirportInfoProxyName(%q) == true", name)
		}
	}

	normalNames := []string{
		"US-10G-01",
		"🇭🇰 Hong Kong 18",
		"🇯🇵 Tokyo IEPL 02",
		"SG-BGP-100G",
		"DIRECT",
		"REJECT",
		"GLOBAL",
		"",
		"   ",
	}
	for _, name := range normalNames {
		if IsAirportInfoProxyName(name) {
			t.Errorf("expected IsAirportInfoProxyName(%q) == false", name)
		}
	}
}

func TestElectGoogleAuthGroupName(t *testing.T) {
	details := map[string]GroupInfo{
		"Proxy":          {Type: "select", All: []string{"HK-01", "US-01"}},
		"Google Voice":   {Type: "select", All: []string{"US-01"}},
		"Google FCM":     {Type: "select", All: []string{"US-01"}},
		"Google Scholar": {Type: "select", All: []string{"US-01"}},
		"Google Pay":     {Type: "select", All: []string{"US-01"}},
		"Google AI":      {Type: "select", All: []string{"US-01"}},
		"Google Gemini":  {Type: "select", All: []string{"US-01"}},
		"Google Direct":  {Type: "select", All: []string{"DIRECT"}},
		"Google AdBlock": {Type: "select", All: []string{"REJECT"}},
		"🔎 Google":       {Type: "select", All: []string{"Proxy", "US-01"}},
	}
	ordered := []string{
		"Proxy", "Google Voice", "Google FCM", "Google Scholar", "Google Pay",
		"Google AI", "Google Gemini", "Google Direct", "Google AdBlock", "🔎 Google",
	}
	if got := ElectGoogleAuthGroupName(ordered, details); got != "🔎 Google" {
		t.Fatalf("got %q, want 🔎 Google", got)
	}

	// Skip a "Google" group that only contains DIRECT/REJECT built-in actions.
	builtinOnly := map[string]GroupInfo{
		"Google":     {Type: "select", All: []string{"DIRECT", "REJECT"}},
		"谷歌服务":       {Type: "select", All: []string{"US-01"}},
		"Google 节点组": {Type: "select", All: []string{"HK-01"}},
	}
	if got := ElectGoogleAuthGroupName([]string{"Google", "谷歌服务", "Google 节点组"}, builtinOnly); got != "谷歌服务" {
		t.Fatalf("got %q, want 谷歌服务", got)
	}

	// Priority 2 fallback when no exact name matches.
	if got := ElectGoogleAuthGroupName([]string{"Proxy", "Google Voice", "Google 节点组"}, builtinOnly); got != "Google 节点组" {
		t.Fatalf("got %q, want Google 节点组", got)
	}

	// No dedicated Google group -> returns "".
	if got := ElectGoogleAuthGroupName([]string{"Proxy", "Google Voice", "Google Scholar", "Google AI"}, details); got != "" {
		t.Fatalf("got %q, want empty string", got)
	}
}

func TestSubscriptionAntiDriftOrderingAndExactGoogleAuthRules(t *testing.T) {
	sub := `
proxies:
  - {name: "2.00 G | 500.00 G", type: socks5, server: info.example.org, port: 1080}
  - {name: "Traffic Reset: 5 Days Left", type: socks5, server: info2.example.org, port: 1080}
  - {name: "HK-01", type: socks5, server: hk.example.org, port: 1080}
  - {name: "US-01", type: socks5, server: us.example.org, port: 1080}
  - {name: "JP-01", type: socks5, server: jp.example.org, port: 1080}
proxy-groups:
  - {name: "Proxy", type: select, proxies: ["2.00 G | 500.00 G", "Traffic Reset: 5 Days Left", "HK-01", "US-01", "JP-01"]}
  - {name: "Google", type: select, proxies: ["2.00 G | 500.00 G", "US-01", "Proxy", "HK-01", "JP-01"]}
  - {name: "YouTube", type: select, proxies: ["JP-01", "Google", "Proxy", "US-01"]}
  - {name: "Google Scholar", type: select, proxies: ["JP-01", "Google", "Proxy", "US-01"]}
  - {name: "AI", type: select, proxies: ["US-01", "Proxy", "HK-01"]}
  - {name: "AllNodes", type: select, include-all-proxies: true}
rules:
  - DOMAIN-SUFFIX,alkalimakersuite-pa.clients6.google.com,AI
  - DOMAIN-SUFFIX,gemini.google.com,AI
  - DOMAIN-SUFFIX,google.com,Google
  - MATCH,Proxy
`

	// Case 1: No saved selections -> airport info nodes demoted, Google/YouTube/Scholar align with Proxy.
	o := DefaultOptions()
	o.Rules = []Rule{{"suffix", "corp.internal", "direct"}}
	r, cfg := compileOK(t, sub, o)

	if cfg["tcp-concurrent"] != false {
		t.Fatal("subscription must keep tcp-concurrent=false")
	}
	if cfg["profile"].(obj)["store-selected"] != true {
		t.Fatal("subscription must enable profile.store-selected")
	}
	if !slices.Equal(r.GroupDetails["Proxy"].All, []string{"HK-01", "US-01", "JP-01", "2.00 G | 500.00 G", "Traffic Reset: 5 Days Left"}) {
		t.Fatalf("airport info nodes not demoted in Proxy: %v", r.GroupDetails["Proxy"].All)
	}
	if r.GroupDetails["Google"].Now != "Proxy" {
		t.Fatalf("expected unselected Google group to align with Proxy, got %q", r.GroupDetails["Google"].Now)
	}
	if r.GroupDetails["YouTube"].Now != "Proxy" || r.GroupDetails["Google Scholar"].Now != "Proxy" {
		t.Fatalf("expected YouTube/Scholar to align with Proxy, got YouTube=%q Scholar=%q",
			r.GroupDetails["YouTube"].Now, r.GroupDetails["Google Scholar"].Now)
	}
	if r.GroupDetails["AllNodes"].Now != "HK-01" {
		t.Fatalf("expected dynamic include-all-proxies group to skip info pseudo-node and pick HK-01, got %q", r.GroupDetails["AllNodes"].Now)
	}

	// Verify exact DOMAIN rules injected between custom rules and rawRules, targeting Google group.
	customIdx := slices.Index(r.Rules, "DOMAIN-SUFFIX,corp.internal,DIRECT")
	accountsIdx := slices.Index(r.Rules, "DOMAIN,accounts.google.com,Google")
	clients6Idx := slices.Index(r.Rules, "DOMAIN,clients6.google.com,Google")
	aiRuleIdx := slices.Index(r.Rules, "DOMAIN-SUFFIX,alkalimakersuite-pa.clients6.google.com,AI")
	if customIdx < 0 || accountsIdx != customIdx+1 || clients6Idx <= accountsIdx || aiRuleIdx <= clients6Idx {
		t.Fatalf("unexpected Google auth rule ordering: custom=%d accounts=%d clients6=%d ai=%d rules=%v",
			customIdx, accountsIdx, clients6Idx, aiRuleIdx, r.Rules)
	}
	for _, rule := range r.Rules {
		if strings.HasPrefix(rule, "DOMAIN-SUFFIX,clients6.google.com,") {
			t.Fatalf("forbidden DOMAIN-SUFFIX on clients6.google.com found: %s", rule)
		}
	}
	for _, host := range []string{
		"accounts.google.com", "accounts.youtube.com", "oauth2.googleapis.com",
		"oauthaccountmanager.googleapis.com", "myaccount.google.com",
		"clients1.google.com", "clients2.google.com", "clients3.google.com",
		"clients4.google.com", "clients5.google.com", "clients6.google.com",
		"apis.google.com", "ssl.gstatic.com", "www.gstatic.com",
	} {
		wantRule := "DOMAIN," + host + ",Google"
		if !slices.Contains(r.Rules, wantRule) {
			t.Fatalf("missing required exact Google auth rule %q", wantRule)
		}
	}

	// Case 2: Saved selections pin Proxy=JP-01, Google=US-01, AI=US-01; YouTube/Scholar follow Google.
	o.SavedGroupSelections = map[string]string{
		"Proxy":  "JP-01",
		"Google": "US-01",
		"AI":     "US-01",
	}
	r2, _ := compileOK(t, sub, o)
	if r2.GroupDetails["Proxy"].Now != "JP-01" || r2.GroupDetails["Google"].Now != "US-01" || r2.GroupDetails["AI"].Now != "US-01" {
		t.Fatalf("saved selections not pinned: Proxy=%q Google=%q AI=%q",
			r2.GroupDetails["Proxy"].Now, r2.GroupDetails["Google"].Now, r2.GroupDetails["AI"].Now)
	}
	if r2.GroupDetails["YouTube"].Now != "Google" || r2.GroupDetails["Google Scholar"].Now != "Google" {
		t.Fatalf("strict Google groups should align to explicitly selected Google group, got YouTube=%q Scholar=%q",
			r2.GroupDetails["YouTube"].Now, r2.GroupDetails["Google Scholar"].Now)
	}
	if r2.GroupDetails["Proxy"].All[len(r2.GroupDetails["Proxy"].All)-1] != "Traffic Reset: 5 Days Left" {
		t.Fatalf("info pseudo-nodes should remain demoted after pinning saved selection: %v", r2.GroupDetails["Proxy"].All)
	}
}

func TestWouldCreateGroupCycleProtection(t *testing.T) {
	chosen := map[string]string{
		"Proxy":   "YouTube",
		"YouTube": "Google",
		"Google":  "HK-01",
	}
	if !wouldCreateGroupCycle("Google", "Proxy", chosen) {
		t.Fatal("expected cycle Google -> Proxy -> YouTube -> Google to be detected")
	}
	if !wouldCreateGroupCycle("Proxy", "Proxy", chosen) {
		t.Fatal("expected self-cycle to be detected")
	}
	if wouldCreateGroupCycle("AI", "Proxy", chosen) {
		t.Fatal("acyclic path AI -> Proxy -> YouTube -> Google -> HK-01 was rejected")
	}
}

func TestSubscriptionUpdateRequiresReconnect(t *testing.T) {
	baseSub := `
proxies:
  - {name: "2.00 G | 500.00 G", type: socks5, server: info.example.org, port: 1080}
  - {name: "HK-01", type: socks5, server: hk.example.org, port: 1080}
  - {name: "US-01", type: socks5, server: us.example.org, port: 1080}
proxy-groups:
  - {name: "Proxy", type: select, proxies: ["2.00 G | 500.00 G", "HK-01", "US-01"]}
  - {name: "Google", type: select, proxies: ["Proxy", "US-01", "HK-01"]}
  - {name: "Auto", type: url-test, proxies: ["HK-01", "US-01"]}
rules:
  - DOMAIN-SUFFIX,google.com,Google
  - MATCH,Proxy
`
	o := DefaultOptions()
	prev, _ := compileOK(t, baseSub, o)
	saved := map[string]string{"Proxy": "HK-01", "Google": "Proxy"}
	live := map[string]string{"Proxy": "HK-01", "Google": "Proxy", "Auto": "HK-01"}

	// 1. Airport info pseudo-node text changed + new unselected node JP-01 added -> no reconnect needed.
	infoAndAddSub := strings.Replace(baseSub, "2.00 G | 500.00 G", "18.75 G | 500.00 G", 2)
	infoAndAddSub = strings.Replace(infoAndAddSub,
		`  - {name: "US-01", type: socks5, server: us.example.org, port: 1080}`,
		`  - {name: "US-01", type: socks5, server: us.example.org, port: 1080}
  - {name: "JP-01", type: socks5, server: jp.example.org, port: 1080}`, 1)
	infoAndAddSub = strings.Replace(infoAndAddSub, `["18.75 G | 500.00 G", "HK-01", "US-01"]`, `["18.75 G | 500.00 G", "HK-01", "US-01", "JP-01"]`, 1)
	nextNoChange, _ := compileOK(t, infoAndAddSub, o)
	if SubscriptionUpdateRequiresReconnect(prev, nextNoChange, saved, live) {
		t.Fatal("airport info rename + adding unselected proxy should not require reconnect")
	}

	// 2. Unselected node US-01 config changed (Proxy selected HK-01) -> no reconnect needed.
	unselectedEdited := strings.Replace(baseSub, "us.example.org", "us2.example.org", 1)
	nextUnselected, _ := compileOK(t, unselectedEdited, o)
	if SubscriptionUpdateRequiresReconnect(prev, nextUnselected, saved, live) {
		t.Fatal("editing unselected proxy should not require reconnect")
	}

	// 3. Selected node HK-01 config changed -> must reconnect.
	selectedEdited := strings.Replace(baseSub, "hk.example.org", "hk2.example.org", 1)
	nextSelectedEdited, _ := compileOK(t, selectedEdited, o)
	if !SubscriptionUpdateRequiresReconnect(prev, nextSelectedEdited, saved, live) {
		t.Fatal("changing active proxy endpoint must require reconnect")
	}

	// 4. Selected node HK-01 removed -> must reconnect.
	removedHK := `
proxies:
  - {name: "US-01", type: socks5, server: us.example.org, port: 1080}
proxy-groups:
  - {name: "Proxy", type: select, proxies: ["US-01"]}
  - {name: "Google", type: select, proxies: ["Proxy", "US-01"]}
  - {name: "Auto", type: url-test, proxies: ["US-01"]}
rules:
  - DOMAIN-SUFFIX,google.com,Google
  - MATCH,Proxy
`
	nextRemoved, _ := compileOK(t, removedHK, o)
	if !SubscriptionUpdateRequiresReconnect(prev, nextRemoved, saved, live) {
		t.Fatal("removing active proxy must require reconnect")
	}

	// 5. Google group explicitly selected US-01 and US-01 changed -> must reconnect even though Proxy uses HK-01.
	if !SubscriptionUpdateRequiresReconnect(prev, nextUnselected, map[string]string{"Proxy": "HK-01", "Google": "US-01"}, nil) {
		t.Fatal("editing active Google group proxy must require reconnect")
	}

	// 6. Routing rule changed -> must reconnect.
	ruleChanged := strings.Replace(baseSub, "MATCH,Proxy", "DOMAIN,example.org,DIRECT\n  - MATCH,Proxy", 1)
	nextRule, _ := compileOK(t, ruleChanged, o)
	if !SubscriptionUpdateRequiresReconnect(prev, nextRule, saved, live) {
		t.Fatal("adding/changing rules must require reconnect")
	}

	// 7. PrimaryGroup changed -> must reconnect.
	primaryChanged := strings.ReplaceAll(baseSub, `"Proxy"`, `"Main"`)
	primaryChanged = strings.ReplaceAll(primaryChanged, "MATCH,Proxy", "MATCH,Main")
	nextPrimary, _ := compileOK(t, primaryChanged, o)
	if !SubscriptionUpdateRequiresReconnect(prev, nextPrimary, saved, live) {
		t.Fatal("changing PrimaryGroup must require reconnect")
	}

	// 8. Activated HTTP provider retains stable upstream fingerprint (random local port must not trigger false reconnect).
	withProvider := `
proxies:
  - {name: "2.00 G | 500.00 G", type: socks5, server: info.example.org, port: 1080}
  - {name: "HK-01", type: socks5, server: hk.example.org, port: 1080}
proxy-providers:
  sub: {type: http, url: https://example.org/nodes}
proxy-groups:
  - {name: "Proxy", type: select, proxies: ["2.00 G | 500.00 G", "HK-01"], use: [sub]}
rules:
  - MATCH,Proxy
`
	oWithID := o
	oWithID.ProfileID = "sub-live-1"
	prevProv, _ := compileOK(t, withProvider, oWithID)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := prevProv.ActivateProviders(ctx); err != nil {
		t.Fatal(err)
	}
	nextProv, _ := compileOK(t, strings.Replace(withProvider, "2.00 G | 500.00 G", "9.00 G | 500.00 G", 2), o)
	if SubscriptionUpdateRequiresReconnect(prevProv, nextProv, map[string]string{"Proxy": "HK-01"}, nil) {
		t.Fatal("ActivateProviders local gateway port or different ProfileID must not trigger false reconnect")
	}
	nextProvURLChanged, _ := compileOK(t, strings.Replace(withProvider, "https://example.org/nodes", "https://example.org/nodes-v2", 1), o)
	if !SubscriptionUpdateRequiresReconnect(prevProv, nextProvURLChanged, map[string]string{"Proxy": "RemoteDynamicNode"}, nil) {
		t.Fatal("changing proxy-provider URL for dynamic selection must require reconnect")
	}
}
