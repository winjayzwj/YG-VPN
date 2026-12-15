package profiles

import (
	"slices"
	"testing"
)

func TestPrivateServerDNSMatchesTunnelPolicy(t *testing.T) {
	o := DefaultOptions()
	o.TunEnabled = true
	_, cfg := compileOK(t, "proxies: [{name: n, type: socks5, server: gateway.lan, port: 443}]\nrules: ['MATCH,n']", o)
	dns := cfg["dns"].(obj)
	policy, _ := dns["proxy-server-nameserver-policy"].(obj)
	for _, zone := range []string{"+.lan", "+.internal", "+.local", "+.home.arpa"} {
		if !slices.Equal(anyStrings(policy[zone]), []string{"system"}) {
			t.Errorf("bootstrap sends %q outside LAN", zone)
		}
	}
	if dns["ipv6"] != true {
		t.Error("IPv6-only local names lose AAAA answers")
	}
}
