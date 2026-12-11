package profiles

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const fixtureWG = `# local
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.1.2.3/32, 2001:db8::2/128
ListenPort = 50444
DNS = 9.9.9.9
[Peer]
PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Endpoint = [2001:db8::3]:51820
AllowedIPs = 0.0.0.0/0, ::/0
`
const yamlNode = `proxies: [{name: n, type: socks5, server: example.org, port: 1080}]`

func compileOK(t *testing.T, raw string, o Options) (Result, obj) {
	t.Helper()
	r, e := Compile([]byte(raw), o)
	if e != nil {
		t.Fatal(e)
	}
	var cfg obj
	if e = yaml.Unmarshal(r.Config, &cfg); e != nil {
		t.Fatal(e)
	}
	return r, cfg
}
func TestNodeRelayAndFallback(t *testing.T) {
	o := DefaultOptions()
	o.ControlPlaneURL = "https://control.example.org"
	o.ProbePort = 10001
	r, cfg := compileOK(t, fixtureWG, o)
	if r.Bridge == nil || r.Bridge.Mode != "udp-pin" || r.Bridge.RemoteEndpoint != "[2001:db8::3]:51820" || r.Bridge.ListenPort != 50444 {
		t.Fatalf("invalid UDP pin plan: %+v", r.Bridge)
	}
	if r.Rules[0] != "DOMAIN,control.example.org,DIRECT" || !slices.Contains(r.Rules, "DOMAIN-SUFFIX,chatgpt.com,YG") || cfg["mixed-port"] != 7897 {
		t.Fatal("node rules or listener defaults")
	}
	if cfg["tcp-concurrent"] != false {
		t.Fatal("tcp-concurrent must remain false")
	}
	if profileCfg, _ := cfg["profile"].(obj); profileCfg["store-selected"] != false {
		t.Fatal("node bundle must keep profile.store-selected=false")
	}
	if cfg["proxy-groups"] != nil {
		t.Fatal("single wireguard node must not generate redundant proxy-groups")
	}
	o.BridgePort = 30100
	o.TunEnabled = true
	_, cfg = compileOK(t, fixtureWG, o)
	proxy := cfg["proxies"].([]any)[0].(obj)
	peer := proxy["peers"].([]any)[0].(obj)
	if peer["port"] != 30100 || peer["allowed-ips"].([]any)[1] != "::/0" || proxy["server"] != "127.0.0.1" || proxy["port"] != 30100 || cfg["tun"].(obj)["route-exclude-address"].([]any)[0] != "2001:db8::3/128" {
		t.Fatal("incorrect bridge or TUN route")
	}
	b := obj{"id": "n1", "name": "Demo", "wireGuardConfig": fixtureWG, "extraProxiesYAML": "  - {name: YG, type: socks5, server: example.com, port: 1080}", "relay": obj{"host": "relay.example.org", "user": "wg", "identityFile": "arbitrary-local-path", "knownHostsFile": "arbitrary-local-path"}}
	raw, _ := json.Marshal(b)
	r, cfg = compileOK(t, string(raw), o)
	if r.Bridge.Mode != "ssh" || r.Bridge.Port != 22 || r.NodeID != "n1" || !slices.Equal(r.Proxies, []string{"YG-2", "YG-WG"}) || bytes.Contains(r.Config, []byte("arbitrary-local-path")) {
		t.Fatal("bundle fallback or relay")
	}
	g := cfg["proxy-groups"].([]any)[0].(obj)
	if g["type"] != "url-test" || g["interval"] != 30 || g["tolerance"] != 80 || g["timeout"] != 3000 || g["expected-status"] != "204" || g["max-failed-times"] != 2 || g["lazy"] != false || g["proxies"].([]any)[1] != "YG-WG" {
		t.Fatalf("incorrect multi-protocol url-test group: %+v", g)
	}
	r, _ = compileOK(t, strings.Replace(fixtureWG, "[2001:db8::3]", "peer.example.org", 1), DefaultOptions())
	if r.Bridge != nil {
		t.Fatal("unexpected relay for hostname")
	}
}
func TestSubscriptionPreservesGroupProviderAndRuleOrder(t *testing.T) {
	raw := yamlNode + `
external-controller: 0.0.0.0:12345
mixed-port: 99
listeners: [{type: http, port: 80}]
proxy-providers: {nodes: {type: http, url: https://example.org/list, path: ../../bad}}
rule-providers: {domains: {type: inline, behavior: domain, payload: ["+.example.net"]}}
proxy-groups:
  - {name: 专用, type: fallback, proxies: [n], use: [nodes], filter: "HK|JP", interval: 30}
rules:
  - RULE-SET,domains,专用
  - MATCH,专用
`
	o := DefaultOptions()
	o.Rules = []Rule{{"suffix", "local", "direct"}}
	o.ControlPlaneURL = "https://cp.example.org"
	r, c := compileOK(t, raw, o)
	want := append([]string{"DOMAIN,cp.example.org,DIRECT", "DOMAIN-SUFFIX,local,DIRECT"}, googleAuthSessionRules("专用")...)
	want = append(want, "RULE-SET,domains,专用", "MATCH,专用")
	if !slices.Equal(r.Rules, want) || r.PrimaryGroup != "专用" || c["mixed-port"] != 7897 || c["listeners"] != nil || c["external-controller"] != nil || bytes.Contains(r.Config, []byte("../../bad")) {
		t.Fatalf("incorrect subscription config: rules=%v", r.Rules)
	}
	if bytes.Contains(r.Config, []byte("YG-DNS-PROXY")) {
		t.Fatal("legacy YG-DNS-PROXY group must not be emitted")
	}
	if profileCfg, _ := c["profile"].(obj); profileCfg["store-selected"] != true {
		t.Fatal("subscription mode must enable profile.store-selected")
	}
	p := c["proxy-providers"].(obj)["nodes"].(obj)
	if !strings.HasPrefix(str(p, "path"), "./providers/proxy-") || !strings.HasPrefix(str(p, "url"), "http://127.0.0.1:0/") {
		t.Fatal("unsafe provider before activation")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if e := r.ActivateProviders(ctx); e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(r.Config, []byte(":0/pending/")) || bytes.Contains(r.Config, []byte("https://example.org/list")) {
		t.Fatal("provider refresh URL was not bound")
	}
}
func TestCompileRejectsUnsafeOrUnrepresentableInput(t *testing.T) {
	for name, input := range map[string]string{
		"hook":                        strings.Replace(fixtureWG, "[Peer]", "PostUp = oops\n[Peer]", 1),
		"invalid peer key":            strings.Replace(fixtureWG, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "short", 1),
		"file provider":               yamlNode + "\nproxy-providers: {p: {type: file, path: secret}}",
		"provider path via extension": yamlNode + "\nproxy-providers: {p: {type: http, format: /../../bad, url: https://example.com/p}}",
		"SSH private key path":        `proxies: [{name: x, type: ssh, server: example.org, port: 22, private-key: local-file}]`,
		"undefined group":             yamlNode + "\nproxy-groups: [{name: g, type: select, proxies: [missing]}]",
		"group cycle":                 yamlNode + "\nproxy-groups: [{name: g, type: select, proxies: [g]}]",
		"yaml tag":                    yamlNode + "\ntest: !!binary Zg==",
		"duplicate mapping":           yamlNode + "\n" + yamlNode,
		"multiple docs":               yamlNode + "\n---\n" + yamlNode,
		"nested external geosite":     yamlNode + "\nrules: ['NOT,((GEOSITE,local.dat:cn)),n']",
		"private provider":            yamlNode + "\nproxy-providers: {p: {type: http, url: https://127.0.0.1/p}}",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Compile([]byte(input), DefaultOptions()); err == nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
}
func TestPolicyAndValidation(t *testing.T) {
	o := DefaultOptions()
	o.RuleSource = "custom"
	o.Fallback = "direct"
	o.Rules = []Rule{{"cidr", "2001:db8::/32", "proxy"}}
	o.AIAppsViaVPN = false
	r, _ := compileOK(t, fixtureWG, o)
	if !slices.Equal(r.Rules, []string{"IP-CIDR6,2001:db8::/32,YG,no-resolve", "MATCH,DIRECT"}) {
		t.Fatal(r.Rules)
	}
	o.RuleSource = "clashSnapshot"
	o.PolicyRules = []string{"DOMAIN,example.org,REJECT"}
	r, _ = compileOK(t, fixtureWG, o)
	if r.Rules[len(r.Rules)-1] != "MATCH,YG" {
		t.Fatal(r.Rules)
	}
	for _, change := range []func(*Options){func(o *Options) { o.Mode = "unknown" }, func(o *Options) { o.SocksPort = o.MixedPort }, func(o *Options) { o.ControllerAddr = "0.0.0.0:7777"; o.ControllerSecret = "x" }, func(o *Options) { o.Rules = []Rule{{"suffix", "a,b", "direct"}} }, func(o *Options) { o.SystemProxyEnabled = true; o.MixedPort = 0; o.SocksPort = 1080 }} {
		v := DefaultOptions()
		change(&v)
		if ValidateOptions(v) == nil {
			t.Fatal("accepted invalid options")
		}
		if _, e := Compile([]byte(yamlNode), v); e == nil {
			t.Fatal("preflight and compile disagree")
		}
	}
}
func TestProviderContentBoundary(t *testing.T) {
	s := providerSource{Kind: "proxy", Format: "yaml"}
	safe, e := sanitizeProvider(s, []byte(yamlNode+"\nlisteners: [{}]"))
	if e != nil || bytes.Contains(safe, []byte("listeners")) {
		t.Fatal("provider boundary")
	}
	if _, e = sanitizeProvider(s, []byte(`proxies: [{name: p, type: ssh, server: example.org, port: 22, private-key: local-file}]`)); e == nil {
		t.Fatal("accepted unsafe downloaded proxy")
	}
	for _, s := range []string{"127.0.0.1", "::ffff:10.0.0.1", "169.254.169.254", "198.18.0.2", "64:ff9b::a00:1"} {
		if publicAddr(netip.MustParseAddr(s)) {
			t.Fatal(s)
		}
	}
	g := &providerGateway{host: "127.0.0.1:1111", prefix: "/secret/", entries: map[string]providerSource{"key": s}}
	for _, tt := range []struct {
		method, path string
		code         int
	}{{"GET", "/wrong/key", 404}, {"POST", "/secret/key", 405}} {
		w := httptest.NewRecorder()
		q := httptest.NewRequest(tt.method, "http://"+g.host+tt.path, nil)
		mux := http.NewServeMux()
		g.Register(mux)
		mux.ServeHTTP(w, q)
		if w.Code != tt.code {
			t.Fatal(w.Code)
		}
	}
}

func TestImportPolicyResolvesGroups(t *testing.T) {
	input := yamlNode + `
proxy-groups:
  - {name: local, type: select, proxies: [DIRECT, n]}
  - {name: remote, type: fallback, proxies: [n, REJECT]}
rules:
  - DOMAIN-SUFFIX,example.org,local
  - RULE-SET,private-list,remote
  - MATCH,remote
`
	p, e := ImportPolicy([]byte(input))
	if e != nil {
		t.Fatal(e)
	}
	if p.SkippedRuleSets != 1 || !slices.Equal(p.Rules, []string{"DOMAIN-SUFFIX,example.org,DIRECT", "MATCH,YG"}) {
		t.Fatal(p)
	}
	o := DefaultOptions()
	o.RuleSource = "clashSnapshot"
	o.PolicyRules = p.Rules
	if e := ValidateOptions(o); e != nil {
		t.Fatal(e)
	}
}
