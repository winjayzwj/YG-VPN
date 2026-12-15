package platform

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

const tunDevice = "YG VPN TUN"
const tunIPv4 = "198.19.0.1"

type tunRequest struct {
	Port, DNSPort int
	Exclude       []string
	Policy        TUNPolicy
}

const tunIPv6 = "fdfe:dcba:9876::1"

func (r tunRequest) config() ([]byte, error) {
	if r.Port < 1 || r.Port > 65535 || r.DNSPort < 1 || r.DNSPort > 65535 || r.DNSPort == r.Port || len(r.Exclude) > 96 {
		return nil, errors.New("invalid TUN ports or rule count")
	}
	exclude := make([]string, 0, len(r.Exclude))
	for _, s := range r.Exclude {
		a, e := netip.ParseAddr(s)
		if e != nil || a.Zone() != "" || a.Unmap().IsUnspecified() || a.Unmap().IsMulticast() {
			return nil, errors.New("TUN exclusions must be individual IP addresses")
		}
		a = a.Unmap()
		exclude = append(exclude, netip.PrefixFrom(a, a.BitLen()).String())
	}
	type object = map[string]any
	proxy := func(name string, port int) object {
		return object{"name": name, "type": "socks5", "server": "127.0.0.1", "port": port, "udp": true}
	}
	proxies := []object{proxy("desktop", r.Port)}
	classes, e := TUNClasses(r.Policy.Predicates)
	if e != nil {
		return nil, e
	}
	if len(classes) != len(r.Policy.Ports) {
		return nil, errors.New("TUN process listener count does not match predicates")
	}
	ports := map[int]bool{r.Port: true, r.DNSPort: true}
	rules := make([]string, 0, len(classes)+1)
	providers := object{}
	var validation []string
	for i, p := range r.Policy.Predicates {
		leaf, _ := p.rule() // Validated above, including the bounded regexp2 subset.
		providers["p"+strconv.Itoa(i)] = object{"type": "inline", "behavior": "classical", "payload": []string{leaf}}
		// Mihomo skips invalid classical entries. Reject them during normal config
		// parsing too, after the final MATCH so these copies never route traffic.
		validation = append(validation, leaf+",desktop")
	}
	for i, members := range classes {
		port := r.Policy.Ports[i]
		if port < 1 || port > 65535 || ports[port] {
			return nil, errors.New("invalid or duplicate TUN listener port")
		}
		ports[port] = true
		label := "app-" + strconv.Itoa(i)
		proxies = append(proxies, proxy(label, port))
		if len(members) == 1 {
			rules = append(rules, "RULE-SET,p"+strconv.Itoa(members[0])+","+label)
			continue
		}
		terms := make([]string, 0, len(members))
		for _, j := range members {
			terms = append(terms, "(RULE-SET,p"+strconv.Itoa(j)+")")
		}
		rules = append(rules, "AND,("+strings.Join(terms, ",")+"),"+label)
	}
	rules = append(rules, "MATCH,desktop")
	rules = append(rules, validation...)
	dns := []string{"udp://127.0.0.1:" + strconv.Itoa(r.DNSPort)}
	return json.Marshal(object{
		"mode": "rule", "log-level": "warning", "ipv6": true, "allow-lan": false, "geo-auto-update": false, "find-process-mode": "always",
		"hosts":   object{tunTestName: []string{tunAnswer4, tunAnswer6}},
		"tun":     object{"enable": true, "device": tunDevice, "inet6-address": []string{tunIPv6 + "/126"}, "stack": "mixed", "auto-route": true, "auto-detect-interface": true, "route-exclude-address": exclude, "dns-hijack": []string{"any:53", "tcp://any:53"}},
		"dns":     object{"enable": true, "use-hosts": true, "ipv6": true, "enhanced-mode": "normal", "cache-algorithm": "yg-forward", "fake-ip-range": tunIPv4 + "/16", "nameserver": dns, "default-nameserver": dns},
		"proxies": proxies, "rules": rules, "rule-providers": providers,
	})
}
