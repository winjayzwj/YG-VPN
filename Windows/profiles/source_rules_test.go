package profiles

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestClassicalIngressCompatibility(t *testing.T) {
	for _, line := range []string{
		"SRC-PORT,80-90", "SRC-IP-CIDR,192.0.2.0/24",
		"IP-CIDR,192.0.2.0/24,src,no-resolve", "IP-CIDR6,2001:db8::/32,no-resolve,src",
		"GEOIP,CN,src", "IP-ASN,64500,src",
		"OR,((DOMAIN,src),(AND,((NETWORK,UDP),(NOT,((SRC-PORT,53))))))",
		"AND,((IP-CIDR6,2001:db8::/32,src),(DOMAIN,example.org))",
		"NOT,((PROCESS-NAME,app.exe))",
	} {
		doc, e := json.Marshal(obj{"proxies": []obj{{"name": "n", "type": "socks5", "server": "example.org", "port": 1080}}, "rule-providers": obj{"p": obj{"type": "inline", "behavior": "classical", "payload": []string{line}}}, "rules": []string{"RULE-SET,p,n"}})
		if e != nil {
			t.Fatal(e)
		}
		opts := DefaultOptions()
		if _, e := Compile(doc, opts); e != nil {
			t.Fatalf("local proxy rejected %q: %v", line, e)
		}
		opts.TunEnabled = true
		if _, e := Compile(doc, opts); e == nil {
			t.Errorf("TUN accepted source/process-sensitive provider %q", line)
		}
		src := providerSource{Kind: "rule", Format: "yaml", Behavior: "classical", Tun: true}
		feed, e := json.Marshal(obj{"payload": []string{line}})
		if e != nil {
			t.Fatal(e)
		}
		if _, e := sanitizeProvider(src, feed); e == nil {
			t.Errorf("remote YAML feed accepted %q", line)
		}
	}
	for _, line := range []string{"RULE-SET,external,src", "AND,((GEOIP,CN,src),(NETWORK,UDP))", " ip-cidr ,10.0.0.0/8, NO-RESOLVE , SRC ", "SRC-IP-ASN,64500"} {
		if tunClassicalCompatible(line) {
			t.Errorf("missed ingress modifier %q", line)
		}
	}
	for _, line := range []string{"DOMAIN,src", "AND,((DOMAIN,src),(DST-PORT,443))", "DOMAIN-SUFFIX,src.example.org", "DOMAIN-KEYWORD,source-process-name", "IP-CIDR6,2001:db8::/32,no-resolve"} {
		if !tunClassicalCompatible(line) {
			t.Errorf("destination condition rejected: %q", line)
		}
	}
}

func TestStaticSourceRulesReachEngineUnchanged(t *testing.T) {
	lines := []string{"SRC-PORT,1011,n", "SRC-IP-CIDR,192.0.2.0/24,n", "IP-CIDR,198.51.100.0/24,n,src", "IP-CIDR6,2001:db8::/32,n,no-resolve,src", "OR,((SRC-PORT,80),(NOT,((IP-CIDR6,2001:db8::/32,src)))),n", "MATCH,n"}
	doc, _ := json.Marshal(obj{"proxies": []obj{{"name": "n", "type": "socks5", "server": "example.org", "port": 1080}}, "rules": lines})
	want := append(googleAuthSessionRules("Proxies"), lines...)
	for _, tun := range []bool{false, true} {
		o := DefaultOptions()
		o.TunEnabled = tun
		o.Rules = nil
		r, e := Compile(doc, o)
		if e != nil || !slices.Equal(r.Rules, want) {
			t.Fatalf("TUN=%v: static metadata lost before engine lowering: err=%v rules=%v", tun, e, r.Rules)
		}
	}
}
