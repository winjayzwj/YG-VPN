package profiles

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

func ValidateOptions(o Options) error {
	if !in(o.Mode, "rule all global direct") || !in(o.Fallback, "proxy direct") || !in(o.RuleSource, "builtin custom clashSnapshot") {
		return errors.New("invalid mode, fallback or policy source")
	}
	if !o.ProxyEnabled && !o.TunEnabled {
		return errors.New("enable a local proxy or TUN")
	}
	if o.SystemProxyEnabled && (!o.ProxyEnabled || o.MixedPort == 0 && o.HTTPPort == 0) {
		return errors.New("Windows system proxy needs an HTTP or mixed listener")
	}
	ports := map[int]bool{}
	for _, port := range []int{o.MixedPort, o.HTTPPort, o.SocksPort, o.ProbePort, o.BridgePort} {
		if port == 0 {
			continue
		}
		if port < 1 || port > 65535 || ports[port] {
			return errors.New("ports must be distinct and in 1–65535")
		}
		ports[port] = true
	}
	if o.ProxyEnabled && o.MixedPort+o.HTTPPort+o.SocksPort == 0 {
		return errors.New("local proxy needs a listener port")
	}
	if o.ControllerAddr != "" {
		host, p, e := net.SplitHostPort(o.ControllerAddr)
		port, pe := strconv.Atoi(p)
		ip, ie := netip.ParseAddr(host)
		if e != nil || pe != nil || ie != nil || !ip.IsLoopback() || ip.Zone() != "" || port < 1 || port > 65535 || ports[port] || !cleanText(o.ControllerSecret, 512) {
			return errors.New("controller requires a distinct loopback port and secret")
		}
	} else if o.ControllerSecret != "" {
		return errors.New("missing controller address")
	}
	if len(o.Rules) > 20000 || len(o.PolicyRules) > 20000 {
		return errors.New("too many policy rules")
	}
	for _, r := range o.Rules {
		if _, e := customRule(r, "YG"); e != nil {
			return e
		}
	}
	d := newData()
	d.node = true
	for i, s := range o.PolicyRules {
		if _, e := d.rule(s); e != nil {
			return fmt.Errorf("policy rule %d: %w", i+1, e)
		}
	}
	if o.RuleSource == "clashSnapshot" && len(o.PolicyRules) == 0 {
		return errors.New("missing Clash policy snapshot")
	}
	if o.ControlPlaneURL != "" {
		if _, e := webURL(o.ControlPlaneURL, false); e != nil {
			return errors.New("invalid control-plane URL")
		}
	}
	return nil
}

type bundle struct {
	Version          *int   `json:"version,omitempty"`
	ID               string `json:"id,omitempty"`
	NodeID           string `json:"nodeID,omitempty"`
	Name             string `json:"name,omitempty"`
	RegionCode       string `json:"regionCode,omitempty"`
	WireGuardConfig  string `json:"wireGuardConfig"`
	ExtraProxiesYAML string `json:"extraProxiesYAML,omitempty"`
	ProtocolType     string `json:"protocolType,omitempty"`
	EndpointHost     string `json:"endpointHost,omitempty"`
	EndpointPort     *int   `json:"endpointPort,omitempty"`
	Relay            *struct {
		Host string `json:"host"`
		User string `json:"user"`
		Port *int   `json:"port,omitempty"`
	} `json:"relay,omitempty"`
}

var relayUser = regexp.MustCompile(`^[a-zA-Z0-9_.][a-zA-Z0-9_.-]{0,63}$`)

func (d *profileData) nodeBundle(b bundle, o Options, r *Result) error {
	d.node = true
	if b.Version != nil && *b.Version != 1 {
		return errors.New("unsupported node bundle version")
	}
	if b.NodeID == "" {
		b.NodeID = b.ID
	}
	if b.NodeID != "" && (!validName(b.NodeID) || strings.ContainsAny(b.NodeID, "/\\:") || strings.Contains(b.NodeID, "..")) {
		return errors.New("invalid node ID")
	}
	if b.Name != "" && !cleanText(b.Name, 256) || b.RegionCode != "" && !cleanText(b.RegionCode, 32) || b.ProtocolType != "" && !cleanText(b.ProtocolType, 64) {
		return errors.New("invalid node metadata")
	}
	r.Name, r.NodeID, r.RegionCode, r.ProtocolType = b.Name, b.NodeID, b.RegionCode, b.ProtocolType
	r.EndpointHost = strings.Trim(b.EndpointHost, "[]")
	if r.EndpointHost != "" && !hostValid(r.EndpointHost) {
		return errors.New("invalid bundle endpoint host")
	}
	if b.EndpointPort != nil {
		r.EndpointPort = *b.EndpointPort
		if r.EndpointPort < 1 || r.EndpointPort > 65535 {
			return errors.New("invalid bundle endpoint port")
		}
	}
	if s := strings.TrimSpace(b.ExtraProxiesYAML); s != "" {
		value, e := yamlValue([]byte(b.ExtraProxiesYAML))
		if e != nil {
			return e
		}
		items, e := maps(value, 1000)
		if e != nil {
			return e
		}
		if e = d.addProxies(items); e != nil {
			return e
		}
	}
	var names []string
	for _, p := range d.proxies {
		names = append(names, str(p, "name"))
	}
	if s := strings.TrimSpace(b.WireGuardConfig); s != "" {
		wg, endpoint, listen, e := wireguard(s)
		if e != nil {
			return e
		}
		host, _, _ := net.SplitHostPort(endpoint)
		if r.EndpointHost == "" {
			r.EndpointHost = host
		}
		if r.EndpointPort == 0 {
			r.EndpointPort, _ = integer(wg["port"])
		}
		if relay := b.Relay; relay != nil {
			if !hostValid(relay.Host) || !relayUser.MatchString(relay.User) || relay.User == "." || relay.User == ".." {
				return errors.New("invalid SSH relay host or user")
			}
			port := 22
			if relay.Port != nil {
				port = *relay.Port
			}
			if port < 1 || port > 65535 {
				return errors.New("invalid SSH relay port")
			}
			r.Bridge = &BridgePlan{Mode: "ssh", Host: relay.Host, User: relay.User, Port: port, RemoteEndpoint: endpoint}
		} else if _, e := netip.ParseAddr(host); e == nil && listen > 0 {
			r.Bridge = &BridgePlan{Mode: "udp-pin", ListenPort: listen, RemoteEndpoint: endpoint}
		}
		if r.Bridge != nil && o.BridgePort != 0 {
			wg["server"], wg["port"] = "127.0.0.1", o.BridgePort
			if peers, ok := wg["peers"].([]obj); ok {
				peers[0]["server"], peers[0]["port"] = wg["server"], wg["port"]
			}
		}
		name := "YG"
		if len(names) > 0 {
			name = "YG-WG"
			names = append(names, name)
		}
		wg["name"] = name
		d.proxies = append(d.proxies, wg)
	} else if b.Relay != nil {
		return errors.New("SSH bridge requires WireGuard")
	}
	if len(d.proxies) == 0 {
		return errors.New("node bundle contains no proxies")
	}
	if len(names) > 1 {
		d.groups = []obj{{
			"name":             "YG",
			"type":             "url-test",
			"proxies":          names,
			"url":              probeURL,
			"interval":         30,
			"tolerance":        80,
			"timeout":          3000,
			"expected-status":  "204",
			"max-failed-times": 2,
			"lazy":             false,
		}}
	} else if len(names) == 1 {
		d.groups = []obj{{"name": "YG", "type": "select", "proxies": names}}
	}
	if r.EndpointHost == "" {
		r.EndpointHost = str(d.proxies[0], "server")
	}
	if r.EndpointPort == 0 {
		r.EndpointPort, _ = integer(d.proxies[0]["port"])
	}
	if r.ProtocolType == "" {
		if b.WireGuardConfig != "" {
			r.ProtocolType = "wireguard"
		} else {
			r.ProtocolType = str(d.proxies[0], "type")
		}
	}
	r.PrimaryGroup = "YG"
	return d.resolveDialers()
}

func decodeSource(raw []byte) (bundle, obj, string, error) {
	var b bundle
	if len(raw) > maxInput || !utf8.Valid(raw) {
		return b, nil, "", errors.New("profile must be UTF-8 and at most 16 MiB")
	}
	body := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}))
	if len(body) == 0 {
		return b, nil, "", errors.New("empty profile")
	}
	for line := range strings.SplitSeq(string(body), "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.EqualFold(line, "[interface]") || strings.EqualFold(line, "[peer]") {
			b.WireGuardConfig = string(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}))
			return b, nil, "wg-quick", nil
		}
		break
	}
	var fields map[string]json.RawMessage
	if body[0] == '{' && json.Unmarshal(body, &fields) == nil && (fields["wireGuardConfig"] != nil || fields["extraProxiesYAML"] != nil || fields["nodeID"] != nil || fields["version"] != nil) {
		if json.Unmarshal(body, &b) != nil {
			return b, nil, "", errors.New("invalid node bundle")
		}
		return b, nil, "ygnode", nil
	}
	value, e := yamlValue(body)
	if e != nil {
		return b, nil, "", e
	}
	doc, ok := value.(obj)
	if !ok || doc == nil {
		return b, nil, "", errors.New("expected a Clash subscription mapping")
	}
	return b, doc, "clash", nil
}

func isDirectControlHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "" {
		return false
	}
	if h == "vpn.zelya.ai" || h == "workers.dev" || strings.HasSuffix(h, ".workers.dev") {
		return false
	}
	return true
}

// Compile performs an offline preflight. With an HTTP provider, call ActivateProviders before launching Mihomo.
func Compile(raw []byte, opts Options) (Result, error) {
	return compileProfile(raw, opts, true)
}

// Inspect validates the same input without generating a credential-bearing
// runtime configuration. Startup and reconnect comparison still use Compile.
func Inspect(raw []byte, opts Options) (Result, error) {
	return compileProfile(raw, opts, false)
}

func compileProfile(raw []byte, opts Options, runtime bool) (Result, error) {
	var r Result
	if e := ValidateOptions(opts); e != nil {
		return r, e
	}
	b, doc, format, err := decodeSource(raw)
	if err != nil {
		return Result{}, err
	}
	d := newData()
	r.Format = format
	if doc == nil {
		err = d.nodeBundle(b, opts, &r)
	} else {
		err = d.subscription(doc, opts, &r)
		if err == nil && len(d.proxies) == 1 && len(d.providers) == 0 {
			p := d.proxies[0]
			r.EndpointHost = str(p, "server")
			r.EndpointPort, _ = integer(p["port"])
			r.ProtocolType = str(p, "type")
		}
	}
	if err != nil {
		return Result{}, err
	}
	if opts.BridgePort != 0 && r.Bridge == nil {
		return Result{}, errors.New("bridge port supplied for direct profile")
	}
	controlHost := ""
	if opts.ControlPlaneURL != "" {
		u, _ := webURL(opts.ControlPlaneURL, false)
		if host := strings.ToLower(u.Hostname()); isDirectControlHost(host) {
			controlHost = host
		}
	}
	r.Rules, err = d.activeRules(opts, r.PrimaryGroup, controlHost)
	if err != nil {
		return Result{}, err
	}
	for _, p := range d.proxies {
		r.Proxies = append(r.Proxies, str(p, "name"))
	}
	for _, g := range d.groups {
		r.Groups = append(r.Groups, str(g, "name"))
	}
	d.populateGroups(&r)
	if d.filterErr != nil {
		return Result{}, d.filterErr
	}
	if !runtime {
		r.sources = nil
		return r, nil
	}
	d.populateFingerprints(&r)
	cfg := header(opts, &r, controlHost, d.proxies, !d.node)
	if len(d.proxies) > 0 {
		cfg["proxies"] = d.proxies
	}
	if opts.TunEnabled {
		d.configureTunnelDNS(cfg, r.PrimaryGroup, opts.Mode)
		// Mihomo otherwise substitutes COMPATIBLE (direct) for empty groups.
		for _, group := range d.groups {
			group["empty-fallback"] = "REJECT"
		}
	}
	if len(d.groups) > 0 {
		cfg["proxy-groups"] = d.groups
	}
	if len(d.providers) > 0 {
		cfg["proxy-providers"] = d.providers
	}
	if len(d.ruleProviders) > 0 {
		cfg["rule-providers"] = d.ruleProviders
	}
	cfg["rules"] = r.Rules
	r.Config, err = yaml.Marshal(cfg)
	if err != nil {
		return Result{}, errors.New("could not encode Mihomo config")
	}
	return r, nil
}

// Only the user core resolves public names. Keep bootstrap and DIRECT
// independent of the tunnel to avoid recursive resolution of its own server.
func (d *profileData) configureTunnelDNS(cfg obj, primary, mode string) {
	dns := cfg["dns"].(obj)
	upstream := []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"}
	dns["default-nameserver"] = upstream
	dns["direct-nameserver"] = upstream
	dns["proxy-server-nameserver"] = upstream
	dns["direct-nameserver-follow-policy"] = true
	local := obj{}
	filters := dns["fake-ip-filter"].([]string)
	for _, zone := range []string{"+.lan", "+.local", "+.home.arpa", "+.internal"} {
		local[zone] = []string{"system"}
		if i := slices.Index(filters, "*"+zone[1:]); i >= 0 {
			filters[i] = zone
		}
	}
	// Node bootstrap has its own resolver and does not inherit the main policy.
	dns["proxy-server-nameserver-policy"] = local
	dns["nameserver-policy"] = local
	dns["ipv6"] = true
	if mode == "direct" {
		dns["nameserver"] = upstream
		return
	}
	// Mihomo splits the decoded fragment on '&' and '=' and reserves
	// RULES. YG is reserved by newData, so subscription names cannot shadow it.
	if primary == "RULES" || strings.ContainsAny(primary, "&=") {
		d.groups = append(d.groups, obj{"type": "select", "name": "YG", "hidden": true, "proxies": []string{primary}})
		primary = "YG"
	}
	suffix := (&url.URL{Fragment: primary}).String()
	dns["nameserver"] = []string{upstream[0] + suffix, upstream[1] + suffix}
}

func header(o Options, r *Result, controlHost string, proxies []obj, storeSelected bool) obj {
	mode := o.Mode
	if mode == "all" {
		mode = "global"
	}
	cfg := obj{
		"bind-address":        "127.0.0.1",
		"allow-lan":           false,
		"mode":                mode,
		"log-level":           "warning",
		"ipv6":                true,
		"tcp-concurrent":      false,
		"unified-delay":       true,
		"find-process-mode":   "strict",
		"keep-alive-interval": 15,
		"geodata-mode":        o.GeoIPDat,
		"geo-auto-update":     false,
		"geox-url":            obj{"geoip": "disabled:", "geosite": "disabled:", "mmdb": "disabled:", "asn": "disabled:"},
		"profile":             obj{"store-selected": storeSelected, "store-fake-ip": false},
		"sniffer": obj{
			"enable":               true,
			"force-dns-mapping":    true,
			"parse-pure-ip":        true,
			"override-destination": false,
			"sniff": obj{
				"HTTP": obj{"ports": []int{80, 443}, "override-destination": false},
				"TLS":  obj{"ports": []int{443}, "override-destination": true},
				"QUIC": obj{"ports": []int{443}, "override-destination": true},
			},
		},
	}
	if o.ControllerAddr != "" {
		cfg["external-controller"] = o.ControllerAddr
		cfg["secret"] = o.ControllerSecret
	}
	if o.ProxyEnabled {
		for key, n := range map[string]int{"mixed-port": o.MixedPort, "port": o.HTTPPort, "socks-port": o.SocksPort} {
			if n > 0 {
				cfg[key] = n
			}
		}
	}
	if o.ProbePort > 0 {
		cfg["listeners"] = []obj{{"name": "yg-probe", "type": "http", "listen": "127.0.0.1", "port": o.ProbePort, "proxy": r.PrimaryGroup}}
	}
	tun := obj{"enable": o.TunEnabled}
	if o.TunEnabled {
		tun["stack"] = "mixed"
		tun["auto-route"] = true
		tun["auto-detect-interface"] = true
		tun["strict-route"] = false
		tun["dns-hijack"] = []string{"any:53", "tcp://any:53"}
		var exclude []string
		addExcludeIP := func(rawHost string) {
			clean := strings.Trim(strings.TrimSpace(rawHost), "[]")
			if ip, err := netip.ParseAddr(clean); err == nil {
				ip = ip.Unmap()
				cidr := fmt.Sprintf("%s/%d", ip, ip.BitLen())
				if !slices.Contains(exclude, cidr) {
					exclude = append(exclude, cidr)
				}
			}
		}
		if r.Bridge != nil {
			switch r.Bridge.Mode {
			case "udp-pin":
				host, _, _ := net.SplitHostPort(r.Bridge.RemoteEndpoint)
				addExcludeIP(host)
			case "ssh":
				addExcludeIP(r.Bridge.Host)
			}
		}
		if len(exclude) > 0 {
			tun["route-exclude-address"] = exclude
		}
	}
	cfg["tun"] = tun
	filters := strings.Fields("*.lan *.local *.internal *.home.arpa +.push.apple.com localhost.ptlogin2.qq.com +.stun.*.* +.stun.*.*.* time.*.com ntp.*.com captive.apple.com +.msftconnecttest.com +.msftncsi.com")
	seen := map[string]bool{}
	for _, f := range filters {
		seen[f] = true
	}
	add := func(host string) {
		host = strings.Trim(strings.TrimSpace(host), "[]")
		if host == "" || seen[host] {
			return
		}
		if _, e := netip.ParseAddr(host); e != nil {
			seen[host] = true
			filters = append(filters, host)
		}
	}
	add(controlHost)
	add(r.EndpointHost)
	for _, p := range proxies {
		add(str(p, "server"))
		switch peers := p["peers"].(type) {
		case []obj:
			for _, peer := range peers {
				add(str(peer, "server"))
			}
		case []any:
			for _, item := range peers {
				if peer, ok := item.(obj); ok {
					add(str(peer, "server"))
				}
			}
		}
	}
	if r.Bridge != nil {
		add(r.Bridge.Host)
	}
	systemPolicy := obj{
		"*.local":                       []string{"system"},
		"*.internal":                    []string{"system"},
		"*.home.arpa":                   []string{"system"},
		"captive.apple.com":             []string{"system"},
		"connectivitycheck.gstatic.com": []string{"system"},
		"+.msftconnecttest.com":         []string{"system"},
		"+.msftncsi.com":                []string{"system"},
	}
	if controlHost != "" {
		if _, e := netip.ParseAddr(controlHost); e != nil {
			systemPolicy[controlHost] = []string{"system"}
		}
	}
	cn := []string{"223.5.5.5", "119.29.29.29"}
	cnFallback := []string{"223.5.5.5", "119.29.29.29", "system", "https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"}
	cfg["dns"] = obj{
		"enable":                  true,
		"ipv6":                    false,
		"enhanced-mode":           "fake-ip",
		"fake-ip-range":           "198.18.0.1/16",
		"fake-ip-filter":          filters,
		"default-nameserver":      cn,
		"nameserver-policy":       systemPolicy,
		"proxy-server-nameserver": cnFallback,
		"direct-nameserver":       cnFallback,
		"nameserver":              cn,
	}
	return cfg
}
