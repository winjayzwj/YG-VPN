package profiles

import (
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const coreTypes = "ss ssr snell socks5 http vmess vless trojan hysteria hysteria2 wireguard tuic ssh mieru anytls " +
	"sudoku masque trusttunnel shadowquic openvpn tailscale zerotier easytier gost-relay"
const proxyScalars = "name type server port udp tfo mptcp ip-version password cipher username uuid alterId tls " +
	"skip-cert-verify servername sni client-fingerprint fingerprint network flow packet-encoding " +
	"xudp packetaddr udp-over-tcp udp-over-tcp-version plugin obfs obfs-param protocol " +
	"protocol-param obfs-password version psk auth auth-str up down ports hop-interval recv-window " +
	"recv-window-conn recv-window-connection disable-mtu-discovery fast-open request-timeout " +
	"heartbeat-interval disable-sni reduce-rtt udp-relay-mode congestion-controller " +
	"congestion-control max-udp-relay-packet-size max-open-streams max-connection-receive-window " +
	"max-stream-receive-window ip ipv6 mtu public-key private-key pre-shared-key " +
	"persistent-keepalive remote-dns-resolve token dialer-proxy idle-session-check-interval " +
	"idle-session-timeout min-idle-session disable-keep-alive encryption udp-packet-mode transport " +
	"multiplexing aead-method authenticated-length bbr-profile cwnd data-ciphers " +
	"data-ciphers-fallback defer-instance-derived-write-time disable-cookies disable-reuse " +
	"enable-encryption encrypted-hello encryption-algorithm ephemeral handshake-mode " +
	"handshake-timeout header-protection-key idle-session-check-interval " +
	"initial-connection-receive-window initial-stream-receive-window ip-stack keep-alive-interval " +
	"latency-first max-concurrency max-datagram-frame-size max-handshake-attempts multiplex " +
	"name-cert-verify obfs-max-packet-size obfs-min-packet-size obfs-protocol packet-addr " +
	"padding-max padding-min physical-mtu ping-interval port-range private-key-passphrase proto " +
	"rekey-after-time reject-after-time refresh-server-ip-interval secure-mode session-key " +
	"tcp-fallback-mode tcp-fallback-relay udp-mtu udp-over-stream udp-over-stream-version zero-rtt"
const nestedScalars = "path host mode tls skip-cert-verify mux v2ray-http-upgrade v2ray-http-upgrade-fast-open " +
	"max-early-data early-data-header-name grpc-service-name grpc-mode grpc-user-agent public-key " +
	"short-id support-x25519mlkem768-xtls password obfs obfs-host version enabled protocol " +
	"max-connections min-streams max-streams padding brutal up down only-tcp password-fingerprint " +
	"method interval timeout fingerprint enable version-hint grpc-user-agent encrypted-hello " +
	"max-concurrency no-grpc-header sc-max-each-post-bytes sc-min-posts-interval-ms x-padding-bytes " +
	"uplink-http-method uplink-chunk-size xmux jc jmin jmax j1 j2 j3 s1 s2 s3 s4 h1 h2 h3 h4 i1 i2 " +
	"i3 i4 i5"
const nestedKeys = "plugin-opts ws-opts http-opts h2-opts grpc-opts reality-opts smux brutal-opts " +
	"http-upgrade-opts ech-opts obfs-opts xhttp-opts amnezia-wg-option"

var headerKey = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

func scalar(v any) bool {
	switch v.(type) {
	case string, int, bool, float64, uint64:
		return true
	}
	return false
}
func fieldError(k string) error {
	// Field names may themselves contain pasted secrets.
	if !regexpField.MatchString(k) {
		return errors.New("unsupported or unsafe proxy option")
	}
	return fmt.Errorf("unsupported or unsafe proxy option %q", k)
}

var regexpField = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]{0,32}$`)

func validateProxy(m obj) error {
	switch str(m, "type") {
	case "shadowsocks":
		m["type"] = "ss"
	case "shadowsocksr":
		m["type"] = "ssr"
	case "gostrelay":
		m["type"] = "gost-relay"
	}
	t := str(m, "type")
	if !validName(str(m, "name")) || !in(t, coreTypes) {
		return errors.New("invalid proxy name or unsupported protocol")
	}
	h := str(m, "server")
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if !hostValid(h) {
		return errors.New("invalid proxy server")
	}
	m["server"] = h
	p, ok := integer(m["port"])
	if !ok || p < 1 || p > 65535 {
		return errors.New("invalid proxy port")
	}
	m["port"] = p
	// These fields only apply on the device that exported the profile.
	delete(m, "interface-name")
	delete(m, "routing-mark")
	for k, v := range m {
		switch {
		case k == "private-key":
			switch t {
			case "wireguard":
				if !wgKey(str(m, k)) {
					return errors.New("invalid inline WireGuard key")
				}
			case "ssh":
				if !inlinePEM(str(m, k), true) {
					return errors.New("SSH private key must be inline PEM")
				}
			default:
				return errors.New("unsupported private-key field")
			}
		case k == "certificate" || k == "cert" || k == "ca" || k == "key":
			if !inlinePEM(str(m, k), k == "key") {
				return errors.New("certificate or key must be inline PEM")
			}

		case k == "plugin":
			if !in(str(m, k), "obfs v2ray-plugin shadow-tls restls") {
				return errors.New("unsupported Shadowsocks plugin")
			}
		case k == "headers":
			if err := checkHeaders(v); err != nil {
				return err
			}
		case k == "peers" && t == "wireguard":
			peers, err := maps(v, 256)
			if err != nil {
				return err
			}
			for _, peer := range peers {
				for field, value := range peer {
					switch field {
					case "server":
						if !hostValid(str(peer, field)) {
							return errors.New("invalid peer host")
						}
					case "port":
						n, ok := integer(value)
						if !ok || n < 1 || n > 65535 {
							return errors.New("invalid peer port")
						}
					case "public-key", "pre-shared-key":
						if !wgKey(str(peer, field)) {
							return errors.New("invalid peer key")
						}
					case "allowed-ips":
						s, e := texts(value, 256)
						if e != nil {
							return e
						}
						for _, v := range s {
							if _, e := netip.ParsePrefix(v); e != nil {
								return errors.New("invalid peer allowed IP")
							}
						}
					case "reserved":
						if !byteList(value) {
							return errors.New("invalid WireGuard reserved bytes")
						}
					default:
						return fieldError(field)
					}
				}
			}
		case k == "reserved":
			if !byteList(v) {
				return errors.New("invalid WireGuard reserved bytes")
			}
		case k == "alpn" || k == "host-key" || k == "host-key-algorithms" || k == "dns":
			ss, e := texts(v, 128)
			if e != nil {
				return e
			}
			if k == "dns" {
				for _, s := range ss {
					if _, e := netip.ParseAddr(s); e != nil {
						return errors.New("expected an IP for WireGuard DNS")
					}
				}
			}
		case in(k, nestedKeys):
			block, ok := v.(obj)
			if !ok {
				return fieldError(k)
			}
			for key, x := range block {
				if key == "headers" {
					if err := checkHeaders(x); err != nil {
						return err
					}
					continue
				}
				if (key == "path" || key == "host") && !scalar(x) {
					if _, e := texts(x, 32); e != nil {
						return e
					}
					continue
				}
				if k == "reality-opts" && key == "short-id" {
					block[key] = fmt.Sprint(x)
				}
				if text, ok := x.(string); ok && text != "" && !cleanText(text, 65536) {
					return errors.New("invalid transport option")
				}
				if !in(key, nestedScalars) || !scalar(x) {
					return fieldError(key)
				}
			}
		case in(k, proxyScalars) && scalar(v):
			if s, ok := v.(string); ok && !cleanText(s, 65536) && s != "" {
				return errors.New("invalid proxy field")
			}
			if in(k, "password uuid short-id public-key pre-shared-key sni servername cipher username flow network client-fingerprint fingerprint") {
				m[k] = fmt.Sprint(v)
			}
		default:
			return fieldError(k)
		}
	}
	switch t {
	case "ss", "ssr":
		if str(m, "cipher") == "" || str(m, "password") == "" && str(m, "cipher") != "none" {
			return errors.New("missing Shadowsocks cipher or password")
		}
	case "trojan", "hysteria2", "anytls":
		if str(m, "password") == "" {
			return errors.New("missing proxy password")
		}
	case "vmess", "vless":
		if str(m, "uuid") == "" {
			return errors.New("missing proxy UUID")
		}
	case "wireguard":
		if !wgKey(str(m, "private-key")) || m["peers"] == nil && !wgKey(str(m, "public-key")) {
			return errors.New("invalid WireGuard key material")
		}
		if m["pre-shared-key"] != nil && !wgKey(str(m, "pre-shared-key")) {
			return errors.New("invalid WireGuard preshared key")
		}
		if str(m, "ip") == "" && str(m, "ipv6") == "" {
			return errors.New("missing WireGuard address")
		}
	}

	return nil
}

func inlinePEM(s string, private bool) bool {
	if !strings.HasPrefix(s, "-----BEGIN ") || len(s) > 128<<10 {
		return false
	}
	found := false
	for strings.TrimSpace(s) != "" {
		block, rest := pem.Decode([]byte(s))
		if block == nil || len(block.Bytes) == 0 {
			return false
		}
		if private {
			if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
				return false
			}
		} else if block.Type != "CERTIFICATE" {
			return false
		}
		found = true
		s = string(rest)
	}
	return found
}

func byteList(v any) bool {
	a, ok := v.([]any)
	if !ok || len(a) != 3 {
		return false
	}
	for _, v := range a {
		n, ok := integer(v)
		if !ok || n < 0 || n > 255 {
			return false
		}
	}
	return true
}
func checkHeaders(v any) error {
	h, ok := v.(obj)
	if !ok {
		return errors.New("invalid HTTP headers")
	}
	for k, v := range h {
		if !headerKey.MatchString(k) {
			return errors.New("invalid HTTP header name")
		}
		if s, ok := v.(string); ok && cleanText(s, 8192) {
			continue
		}
		if _, e := texts(v, 32); e != nil || v == nil {
			return errors.New("invalid HTTP header value")
		}
	}
	return nil
}

type profileData struct {
	filterErr                error
	views                    map[[3]string]candidates
	byName                   map[string]obj
	proxies, groups          []obj
	providers, ruleProviders obj
	rules                    []string
	names                    map[string]string
	used                     map[string]bool
	node                     bool
}

func newData() *profileData {
	d := &profileData{names: map[string]string{}, used: map[string]bool{}}
	for _, name := range strings.Fields("DIRECT REJECT REJECT-DROP PASS PASS-RULE GLOBAL COMPATIBLE YG YG-WG") {
		d.used[name] = true
	}
	return d
}
func (d *profileData) name(raw string) (string, error) {
	if !validName(raw) {
		return "", errors.New("invalid proxy or group name")
	}
	if _, ok := d.names[raw]; ok {
		return "", errors.New("duplicate proxy or group name")
	}
	name := raw
	for i := 2; d.used[strings.ToUpper(name)]; i++ {
		name = raw + "-" + strconv.Itoa(i)
	}
	d.used[strings.ToUpper(name)] = true
	d.names[raw] = name
	return name, nil
}
func (d *profileData) target(raw string) (string, bool) {
	if n, ok := d.names[raw]; ok {
		return n, true
	}
	switch strings.ToUpper(raw) {
	case "DIRECT", "REJECT", "REJECT-DROP", "PASS":
		return strings.ToUpper(raw), true
	case "PASS-RULE":
		return "PASS", true
	case "COMPATIBLE":
		return "DIRECT", true
	}
	if d.node && raw == "YG" {
		return "YG", true
	}
	return "", false
}
func (d *profileData) addProxies(items []obj) error {
	for i, m := range items {
		raw := str(m, "name")
		name, e := d.name(raw)
		if e != nil {
			return e
		}
		if t := str(m, "type"); t == "direct" || t == "reject" {
			d.names[raw] = strings.ToUpper(t)
			continue
		}
		if e := validateProxy(m); e != nil {
			return fmt.Errorf("proxy %d: %w", i+1, e)
		}
		m["name"] = name
		d.proxies = append(d.proxies, m)
	}
	return nil
}
