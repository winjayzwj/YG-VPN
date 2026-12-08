package profiles

import (
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

func wgKey(s string) bool {
	b, e := base64.StdEncoding.DecodeString(s)
	return e == nil && len(b) == 32
}
func wireguard(raw string) (obj, string, int, error) {
	var iface, peer, section map[string]string
	var permitted string
	for _, line := range strings.Split(strings.TrimPrefix(raw, "\ufeff"), "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		switch strings.ToLower(line) {
		case "":
			continue
		case "[interface]":
			if iface != nil {
				return nil, "", 0, errors.New("duplicate WireGuard interface")
			}
			iface = map[string]string{}
			section = iface
			permitted = "privatekey address listenport dns mtu"
			continue
		case "[peer]":
			if peer != nil {
				return nil, "", 0, errors.New("a YG WireGuard profile requires exactly one peer")
			}
			peer = map[string]string{}
			section = peer
			permitted = "publickey presharedkey allowedips endpoint persistentkeepalive"
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if !ok || section == nil || !in(key, permitted) {
			return nil, "", 0, errors.New("unsupported WireGuard setting or hook")
		}
		if prev, exists := section[key]; exists {
			if !in(key, "address dns allowedips") {
				return nil, "", 0, errors.New("duplicate WireGuard setting")
			}
			value = prev + "," + value
		}
		section[key] = value
	}
	if !wgKey(iface["privatekey"]) || !wgKey(peer["publickey"]) {
		return nil, "", 0, errors.New("WireGuard key must be 32 bytes")
	}
	h, p, e := net.SplitHostPort(peer["endpoint"])
	port, pe := strconv.Atoi(p)
	if e != nil || pe != nil || !hostValid(h) || port < 1 || port > 65535 {
		return nil, "", 0, errors.New("invalid WireGuard endpoint")
	}
	m := obj{"type": "wireguard", "private-key": iface["privatekey"], "public-key": peer["publickey"], "udp": true, "remote-dns-resolve": true, "server": h, "port": port, "mtu": 1360, "persistent-keepalive": 25}
	if psk := peer["presharedkey"]; psk != "" {
		if !wgKey(psk) {
			return nil, "", 0, errors.New("invalid WireGuard preshared key")
		}
		m["pre-shared-key"] = psk
	}
	for _, s := range strings.Split(iface["address"], ",") {
		s = strings.TrimSpace(s)
		a, err := netip.ParseAddr(s)
		if err != nil {
			prefix, e := netip.ParsePrefix(s)
			if e != nil {
				return nil, "", 0, errors.New("invalid WireGuard interface address")
			}
			a = prefix.Addr()
		}
		field := "ip"
		if a.Is6() {
			field = "ipv6"
		}
		if m[field] == nil {
			m[field] = a.String()
		}
	}
	var dns []string
	for _, s := range strings.Split(iface["dns"], ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if a, e := netip.ParseAddr(s); e == nil {
			dns = append(dns, a.String())
		} else if !hostValid(s) {
			return nil, "", 0, errors.New("invalid WireGuard DNS entry")
		}
	}
	if len(dns) == 0 {
		dns = []string{"1.1.1.1", "8.8.8.8"}
	}
	m["dns"] = dns
	if raw := peer["allowedips"]; raw != "" {
		var prefixes []string
		for _, s := range strings.Split(raw, ",") {
			p, e := netip.ParsePrefix(strings.TrimSpace(s))
			if e != nil {
				return nil, "", 0, errors.New("invalid WireGuard AllowedIPs")
			}
			prefixes = append(prefixes, p.Masked().String())
		}
		// The shorthand WireGuard outbound assumes default routes. Explicit peers retain split routes.
		p := obj{"server": h, "port": port, "public-key": peer["publickey"], "allowed-ips": prefixes}
		if key := m["pre-shared-key"]; key != nil {
			p["pre-shared-key"] = key
		}
		delete(m, "public-key")
		delete(m, "pre-shared-key")
		m["peers"] = []obj{p}

	}
	listen := 0
	for _, f := range []struct{ value, key string }{{iface["mtu"], "mtu"}, {peer["persistentkeepalive"], "persistent-keepalive"}, {iface["listenport"], "listen"}} {
		if f.value == "" {
			continue
		}
		n, e := strconv.Atoi(f.value)
		if e != nil || n < 0 || n > 65535 {
			return nil, "", 0, errors.New("invalid WireGuard numeric setting")
		}
		switch f.key {
		case "mtu":
			m[f.key] = min(1500, max(1280, n))
		case "listen":
			listen = n
		default:
			m[f.key] = max(15, n)
		}
	}
	return m, net.JoinHostPort(h, strconv.Itoa(port)), listen, nil
}
