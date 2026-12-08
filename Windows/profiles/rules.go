package profiles

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

const ruleKinds = "DOMAIN DOMAIN-SUFFIX DOMAIN-KEYWORD DOMAIN-WILDCARD DOMAIN-REGEX GEOIP GEOSITE IP-CIDR " +
	"IP-CIDR6 IP-SUFFIX DST-PORT NETWORK PROCESS-NAME PROCESS-PATH PROCESS-NAME-WILDCARD " +
	"PROCESS-PATH-WILDCARD PROCESS-NAME-REGEX PROCESS-PATH-REGEX AND OR NOT RULE-SET SRC-IP-CIDR " +
	"SRC-PORT IP-ASN"

var geoKey = regexp.MustCompile(`^[A-Za-z0-9_!@.-]+$`)
var nestedGeo = regexp.MustCompile(`(?i)(?:^|\()\s*(?:geoip|geosite)\s*,\s*([^,)]+)`)
var unsafeCondition = regexp.MustCompile(`(?i)(?:^|\()\s*(?:script|sub-rule|rule-set|rule-provider|in-rule|geoasn|src-geoip)\s*,`)

func condition(kind, value string) error {
	if !cleanText(value, 8192) || strings.Contains(value, "://") {
		return errors.New("invalid rule condition")
	}
	if in(kind, "GEOIP GEOSITE") && !geoKey.MatchString(value) {
		return errors.New("external GeoData references are unsupported")
	}
	if in(kind, "IP-CIDR IP-CIDR6 SRC-IP-CIDR") {
		if _, e := netip.ParsePrefix(value); e != nil {
			return errors.New("invalid CIDR rule")
		}
	}
	if in(kind, "AND OR NOT") {
		if !strings.HasPrefix(value, "(") || !strings.HasSuffix(value, ")") || unsafeCondition.MatchString(value) {
			return errors.New("invalid or unsupported nested rule")
		}
		for _, m := range nestedGeo.FindAllStringSubmatch(value, -1) {
			if !geoKey.MatchString(strings.TrimSpace(m[1])) {
				return errors.New("invalid nested GeoData reference")
			}
		}
	}
	return nil
}
func (d *profileData) rule(line string) (string, error) {
	if !cleanText(line, 8192) {
		return "", errors.New("invalid rule text")
	}
	f := strings.Split(line, ",")
	for i := range f {
		f[i] = strings.TrimSpace(f[i])
	}
	kind := strings.ToUpper(f[0])
	if kind == "FINAL" || kind == "MATCH" {
		if len(f) == 3 && f[1] == "" {
			f = f[1:]
		}
		if len(f) != 2 {
			return "", errors.New("invalid MATCH rule")
		}
		target, ok := d.target(f[1])
		if !ok {
			return "", errors.New("unknown MATCH target")
		}
		return "MATCH," + target, nil
	}
	if !in(kind, ruleKinds) || len(f) < 3 {
		return "", errors.New("unsupported rule type or syntax")
	}
	pos := len(f) - 1
	if !in(kind, "AND OR NOT DOMAIN-REGEX PROCESS-NAME-REGEX PROCESS-PATH-REGEX") {
		pos = 2
		for _, opt := range f[pos+1:] {
			if !in(opt, "no-resolve src") {
				return "", errors.New("unsupported rule option")
			}
		}
	}
	val := strings.Join(f[1:pos], ",")
	if e := condition(kind, val); e != nil {
		return "", e
	}
	if kind == "RULE-SET" && d.ruleProviders[val] == nil {
		return "", errors.New("unknown rule provider")
	}
	target, ok := d.target(f[pos])
	if !ok {
		return "", errors.New("unknown rule target")
	}
	f[0], f[pos] = kind, target
	return strings.Join(f, ","), nil
}

// Classical feeds can change after the ingress classifier has started. Inspect
// every logical child, distinguishing a literal payload ("DOMAIN,src") from
// a source modifier ("GEOIP,CN,src"). Ambiguous nested syntax fails closed.
func tunClassicalCompatible(line string) bool {
	upper := strings.ToUpper(line)
	if !strings.Contains(upper, "SRC") && !strings.Contains(upper, "PROCESS-") {
		return true
	}
	var fields [33]int
	depth, start := 0, 0
	for i := 0; i <= len(line); i++ {
		if i < len(line) && line[i] != ',' && line[i] != '(' && line[i] != ')' {
			continue
		}
		token := strings.ToUpper(strings.TrimSpace(line[start:i]))
		if fields[depth] == 0 && (strings.HasPrefix(token, "SRC-") || strings.HasPrefix(token, "PROCESS-")) || fields[depth] >= 2 && token == "SRC" {
			return false
		}
		if i == len(line) {
			break
		}
		switch line[i] {
		case ',':
			fields[depth]++
		case '(':
			if depth+1 == len(fields) {
				return false
			}
			depth++
			fields[depth] = 0
		case ')':
			if depth == 0 {
				return false
			}
			depth--
		}
		start = i + 1
	}
	return depth == 0
}

func rulePayload(behavior string, lines []string, tun bool) error {
	for _, line := range lines {
		switch behavior {
		case "classical":
			if tun && !tunClassicalCompatible(line) {
				return errors.New("TUN 无法安全执行此 classical provider 条件（源地址、源端口、进程或不明确的嵌套），请使用本地代理模式")
			}
			kind, v, ok := strings.Cut(line, ",")
			kind = strings.ToUpper(strings.TrimSpace(kind))
			if !ok || !in(kind, ruleKinds) || kind == "RULE-SET" {
				return errors.New("unsupported rule provider condition")
			}
			// Both option orders describe the same rule. Keep the original feed
			// bytes for Mihomo; strip options only for validating its operand.
			for {
				i := strings.LastIndexByte(v, ',')
				if i < 0 || !in(strings.ToLower(strings.TrimSpace(v[i+1:])), "no-resolve src") {
					break
				}
				v = v[:i]
			}
			if e := condition(kind, v); e != nil {
				return e
			}
		case "ipcidr":
			if _, e := netip.ParsePrefix(line); e != nil {
				return errors.New("invalid provider IP prefix")
			}
		case "domain":
			if strings.ContainsAny(line, ",/\\:") {
				return errors.New("invalid domain provider entry")
			}
		default:
			return errors.New("invalid rule provider behavior")
		}
	}
	return nil
}

func customRule(r Rule, primary string) (string, error) {
	target := primary
	switch r.Action {
	case "direct":
		target = "DIRECT"
	case "proxy":
	default:
		return "", errors.New("invalid custom rule action")
	}
	s := strings.TrimSpace(r.Value)
	switch r.Kind {
	case "suffix", "domain":
		s = strings.ToLower(strings.Trim(s, "."))
		if !hostValid(s) || strings.Contains(s, ":") {
			return "", errors.New("invalid domain suffix")
		}
		return "DOMAIN-SUFFIX," + s + "," + target, nil
	case "cidr":
		p, e := netip.ParsePrefix(s)
		if e != nil {
			return "", errors.New("invalid custom rule CIDR")
		}
		k := "IP-CIDR"
		if p.Addr().Is6() {
			k = "IP-CIDR6"
		}
		return k + "," + s + "," + target + ",no-resolve", nil
	default:
		return "", errors.New("invalid custom rule type")
	}
}

const aiDomains = "gemini.google.com aistudio.google.com generativelanguage.googleapis.com " +
	"gemini-pa.googleapis.com geminiweb-pa.clients6.google.com geminiweb-pa.clients.google.com " +
	"businessaicode.googleapis.com antigravity.google antigravity.google.com " +
	"antigravity-pa.googleapis.com cloudcode-pa.googleapis.com daily-cloudcode-pa.googleapis.com " +
	"chatgpt.com openai.com oaistatic.com oaiusercontent.com chatgpt.livekit.cloud"

func (d *profileData) activeRules(opts Options, primary, controlHost string) ([]string, error) {
	var rules []string
	emitted := map[string]bool{}
	appendUnique := func(line string) {
		if !emitted[line] {
			emitted[line] = true
			rules = append(rules, line)
		}
	}
	if controlHost != "" {
		cp := "DOMAIN," + controlHost + ",DIRECT"
		if a, e := netip.ParseAddr(controlHost); e == nil {
			k := "IP-CIDR"
			if a.Is6() {
				k = "IP-CIDR6"
			}
			cp = fmt.Sprintf("%s,%s/%d,DIRECT,no-resolve", k, a, a.BitLen())
		}
		appendUnique(cp)
	}
	if opts.AIAppsViaVPN && d.node {
		for _, exe := range []string{"Gemini.exe", "Google Gemini.exe", "Antigravity.exe", "ChatGPT.exe"} {
			appendUnique("PROCESS-NAME," + exe + "," + primary)
		}
		for _, domain := range strings.Fields(aiDomains) {
			appendUnique("DOMAIN-SUFFIX," + domain + "," + primary)
		}
	}
	for _, r := range opts.Rules {
		line, e := customRule(r, primary)
		if e != nil {
			return nil, e
		}
		appendUnique(line)
	}
	if d.node {
		switch opts.RuleSource {
		case "", "builtin":
			return append(rules, "GEOSITE,private,DIRECT", "GEOIP,private,DIRECT,no-resolve", "DOMAIN-SUFFIX,local,DIRECT", "GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve", "MATCH,YG"), nil
		case "clashSnapshot":
			if len(opts.PolicyRules) == 0 {
				return nil, errors.New("Clash snapshot has no policy rules")
			}
			snapshot := newData()
			snapshot.node = true
			for _, line := range opts.PolicyRules {
				v, e := snapshot.rule(line)
				if e != nil {
					return nil, e
				}
				rules = append(rules, v)
			}
		case "custom":
			if opts.Fallback == "direct" {
				primary = "DIRECT"
			}
		default:
			return nil, errors.New("unsupported rule source")
		}
	} else {
		googleTarget := d.electGoogleAuthGroup()
		if googleTarget == "" && primary != "" && !strings.EqualFold(primary, "GLOBAL") {
			googleTarget = primary
		}
		for _, authRule := range googleAuthSessionRules(googleTarget) {
			appendUnique(authRule)
		}
		for _, rule := range d.rules {
			appendUnique(rule)
		}
	}
	for _, r := range rules {
		if strings.HasPrefix(r, "MATCH,") {
			return rules, nil
		}
	}
	return append(rules, "MATCH,"+primary), nil
}
