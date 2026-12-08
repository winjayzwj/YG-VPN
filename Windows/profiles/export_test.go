package profiles

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const splitFixture = `
proxies:
  - {name: 'YG', type: socks5, server: east.example.org, port: 1080, password: "local-test"}
  - {name: West, type: socks5, server: west.example.org, port: 1080}
proxy-providers:
  local:
    type: inline
    payload: [{name: East2, type: socks5, server: east2.example.org, port: 1080}]
  remote: {type: http, url: https://example.org/refresh}
proxy-groups:
  - {name: Select, type: select, proxies: [YG, West], use: [local, remote]}
  - {name: WestOnly, type: select, include-all-proxies: true, filter: West}
rules: ['DOMAIN,example.org,DIRECT', 'MATCH,Select']
`

func TestSplitNodesPortableAndIndependent(t *testing.T) {
	nodes, e := SplitNodes([]byte(splitFixture))
	if e != nil {
		t.Fatal(e)
	}
	if len(nodes) != 3 || nodes[0].Name != "YG" || nodes[2].Provider != "local" {
		t.Fatalf("unexpected names or count, got %d", len(nodes))
	}
	if !slices.Equal(nodes[1].Groups, []string{"Select", "WestOnly"}) || !slices.Equal(nodes[2].Groups, []string{"Select"}) {
		t.Fatal("missing local group membership")
	}
	for _, n := range nodes {
		var b bundle
		if e := json.Unmarshal(n.Data, &b); e != nil {
			t.Fatal(e)
		}
		if b.Version == nil || *b.Version != 1 || b.Name != n.Name || b.ProtocolType != "socks5" || b.EndpointPort == nil || *b.EndpointPort != 1080 {
			t.Fatal("incomplete node bundle")
		}
		ls := strings.Split(strings.TrimSuffix(b.ExtraProxiesYAML, "\n"), "\n")
		if !strings.HasPrefix(ls[0], "  - name:") {
			t.Fatal("macOS node reader requires name first")
		}
		for _, l := range ls {
			if !strings.HasPrefix(l, "  ") {
				t.Fatal("proxy escaped list indentation")
			}
		}
		r, e := Compile(n.Data, DefaultOptions())
		if e != nil || len(r.Proxies) != 1 || r.Format != "ygnode" {
			t.Fatal("node could not be compiled independently", e)
		}
	}
	if !bytes.Contains(nodes[0].Data, []byte("local-test")) {
		t.Fatal("export lost proxy credentials")
	}
	summary, _ := json.Marshal(nodes)
	if bytes.Contains(summary, []byte("local-test")) || bytes.Contains(summary, []byte("wireGuardConfig")) {
		t.Fatal("credential-bearing file leaked into node summaries")
	}
	if _, e := ExportNode([]byte(splitFixture), ""); e == nil {
		t.Fatal("subscription was flattened without explicit split")
	}
}
func TestExportConfYAMLAndBundle(t *testing.T) {
	data, e := ExportNode([]byte(fixtureWG), "My WG")
	if e != nil {
		t.Fatal(e)
	}
	var b bundle
	if json.Unmarshal(data, &b) != nil || b.Name != "My WG" || b.WireGuardConfig != fixtureWG || b.ProtocolType != "wireguard" {
		t.Fatal("wg-quick round trip")
	}
	yml := `proxies: [{name: Europe, type: trojan, password: "oauth-test", server: proxy.example.org, port: 443, sni: cert.example.org}]`
	data, e = ExportNode([]byte(yml), "")
	if e != nil {
		t.Fatal(e)
	}
	if json.Unmarshal(data, &b) != nil || b.Name != "Europe" || !strings.Contains(b.ExtraProxiesYAML, "oauth-test") || !strings.Contains(b.ExtraProxiesYAML, "cert.example.org") {
		t.Fatal("single-node export lost alias, authentication or TLS configuration")
	}
	raw, _ := json.Marshal(obj{"version": 1, "name": "JP", "nodeID": "jp1", "regionCode": "JP", "wireGuardConfig": fixtureWG, "extraProxiesYAML": b.ExtraProxiesYAML, "protocolType": "wg", "endpointHost": "edge.example.org", "endpointPort": 12345, "relay": obj{"host": "relay.example.org", "port": 2222, "user": "vpn", "identityFile": "/private/identity", "knownHostsFile": "/private/hosts"}})
	data, e = ExportNode(raw, "")
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(data, &b); e != nil || b.WireGuardConfig != fixtureWG || b.NodeID != "jp1" || b.RegionCode != "JP" || b.ProtocolType != "wg" || b.EndpointHost != "edge.example.org" || *b.EndpointPort != 12345 || b.Relay.Host != "relay.example.org" || b.Relay.User != "vpn" || *b.Relay.Port != 2222 || b.Name != "JP" {
		t.Fatal("node metadata round trip")
	}
	if bytes.Contains(data, []byte("/private/")) || !bytes.Contains(data, []byte("oauth-test")) {
		t.Fatal("incorrect portable credential handling")
	}
	r, e := Compile(data, DefaultOptions())
	if e != nil || r.Bridge == nil || r.Bridge.Mode != "ssh" || len(r.Proxies) != 2 {
		t.Fatal("fallback and SSH bundle did not round trip", e)
	}
}
func TestExportBoundaries(t *testing.T) {
	const chain = `proxies:
  - {name: a, type: socks5, server: hop.example.org, port: 1080}
  - {name: b, type: socks5, server: exit.example.org, port: 1080, dialer-proxy: a}
`
	for _, raw := range []string{chain, "proxy-providers: {p: {type: http, url: https://example.org/sub}}", yamlNode + "\nproxies: []"} {
		if ns, e := SplitNodes([]byte(raw)); e == nil || ns != nil {
			t.Fatal("invalid or dependent bulk import returned a partial result")
		}
	}
	if _, e := ExportNode([]byte(yamlNode+"\nrules: ['DOMAIN,local,DIRECT']"), ""); e == nil {
		t.Fatal("single proxy with a custom routing policy needs .yaml")
	}
	if _, e := ExportNode([]byte(fixtureWG+"\n[Peer]\nEndpoint = example.org:1234\n"), ""); e == nil {
		t.Fatal("multiple peers lost silently")
	}
}
func TestGroupPreviewAndTUNProvider(t *testing.T) {
	r, e := Compile([]byte(splitFixture), DefaultOptions())
	if e != nil {
		t.Fatal(e)
	}
	g := r.GroupDetails["Select"]
	if g.Type != "select" || !slices.Equal(g.All, []string{"YG-2", "West", "East2"}) || g.Now != "YG-2" || g.Hidden || r.ProxyTypes["East2"] != "socks5" {
		t.Fatal("incorrect offline group preview")
	}
	if !slices.Equal(r.GroupDetails["WestOnly"].All, []string{"West"}) {
		t.Fatal("offline group filter was not applied")
	}
	const rule = "NOT,((PROCESS-NAME,ChatGPT.exe))"
	raw := []byte(yamlNode + "\nrule-providers: {proc: {type: inline, behavior: classical, payload: ['" + rule + "']}}")
	o := DefaultOptions()
	if _, e := Compile(raw, o); e != nil {
		t.Fatal(e)
	}
	o.TunEnabled = true
	if _, e := Compile(raw, o); e == nil {
		t.Fatal("inline classical process rule reached the dual-core TUN")
	}
	src := providerSource{Kind: "rule", Format: "text", Behavior: "classical", Tun: true}
	if _, e := sanitizeProvider(src, []byte(rule)); e == nil {
		t.Fatal("downloaded classical process rule reached the dual-core TUN")
	}
}

func TestExportPreservesCredentialSpellingAndUnicodeAlias(t *testing.T) {
	input := []byte(`proxies: [{name: "🇯🇵 日本", type: trojan, server: jp.example.org, port: 443, password: 00071}]`)
	data, e := ExportNode(input, "")
	if e != nil {
		t.Fatal(e)
	}
	var b bundle
	if json.Unmarshal(data, &b) != nil || !strings.HasPrefix(b.ExtraProxiesYAML, "  - name: '🇯🇵 日本'\n") {
		t.Fatal("node name is not readable by the macOS v1 reader")
	}
	v, e := yamlValue([]byte(b.ExtraProxiesYAML))
	if e != nil {
		t.Fatal(e)
	}
	ps, e := maps(v, 1)
	if e != nil || len(ps) != 1 || str(ps[0], "password") != "00071" {
		t.Fatal("numeric-looking credential changed")
	}
}
