package engine

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
	"ygvpn/windows/platform"
)

// Only fields after the target (or after the payload in a nested condition)
// are modifiers. A target, domain or regex containing "src" is ordinary data.
func sourceCondition(kind, rest string, top bool, replace func(platform.TUNPredicate) (string, error)) (string, bool, error) {
	fields := strings.Split(rest, ",")
	payload := strings.TrimSpace(fields[0])
	options := fields[1:]
	target := ""
	if top && len(options) > 0 {
		target = "," + strings.TrimSpace(options[0])
		options = options[1:]
	}
	for i := range options {
		options[i] = strings.TrimSpace(options[i])
		if options[i] != "src" && strings.EqualFold(options[i], "src") {
			return "", true, errors.New("TUN 源地址修饰符必须写作小写 src")
		}
	}
	hasSrc := slices.Contains(options, "src")
	switch kind {
	case "SRC-PORT", "SRC-IP-CIDR":
	case "IP-CIDR", "IP-CIDR6":
		if !hasSrc {
			return "", false, nil
		}
		kind = "SRC-IP-CIDR"
	default:
		if hasSrc || strings.HasPrefix(kind, "SRC-") {
			return "", true, fmt.Errorf("TUN 无法转发 %s 的源条件，请使用本地代理模式", kind)
		}
		return "", false, nil
	}
	if top && target == "" || payload == "" {
		return "", true, errors.New("无效的源端口或源地址条件")
	}
	for _, opt := range options {
		if opt != "src" && opt != "no-resolve" {
			return "", true, errors.New("不支持的源地址或源端口修饰符")
		}
	}
	name, err := replace(platform.TUNPredicate{Kind: kind, Value: payload})
	return name + target, true, err
}

// mapCondition follows Mihomo's ParseRulePayload: regex and logical payloads
// may contain commas; only logical nodes contain child conditions.
func mapCondition(line string, top bool, depth int, replace func(platform.TUNPredicate) (string, error)) (string, error) {
	if depth > 32 {
		return "", errors.New("TUN 逻辑规则嵌套超过 32 层")
	}
	rawKind, rest, ok := strings.Cut(line, ",")
	if !ok {
		return "", errors.New("无效的 TUN 规则")
	}
	kind := strings.ToUpper(strings.TrimSpace(rawKind))
	logical := kind == "AND" || kind == "OR" || kind == "NOT"
	if !logical && !strings.HasSuffix(kind, "-REGEX") && kind != "MATCH" {
		if mapped, handled, err := sourceCondition(kind, rest, top, replace); handled {
			return mapped, err
		}
	}
	switch kind {
	case "PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX":
	default:
		if !logical {
			return line, nil
		}
	}
	payload, suffix := rest, ""
	if logical || strings.HasSuffix(kind, "-REGEX") {
		if top {
			at := strings.LastIndexByte(rest, ',')
			if at < 0 {
				return "", errors.New("TUN 规则缺少策略目标")
			}
			payload, suffix = rest[:at], rest[at:]
		}
	} else if at := strings.IndexByte(rest, ','); at >= 0 {
		payload, suffix = rest[:at], rest[at:]
	}
	payload = strings.TrimSpace(payload)
	if !logical {
		if payload == "" {
			return "", errors.New("进程条件不能为空")
		}
		next, err := replace(platform.TUNPredicate{Kind: kind, Value: payload})
		return next + suffix, err
	}
	if len(payload) < 2 || payload[0] != '(' || payload[len(payload)-1] != ')' {
		return "", errors.New("TUN 逻辑条件需要括号")
	}
	children := strings.TrimSpace(payload[1 : len(payload)-1])
	var parts []string
	for children != "" {
		if children[0] != '(' {
			return "", errors.New("无效的 TUN 逻辑子条件")
		}
		level, end := 0, -1
		for i := 0; i < len(children); i++ {
			switch children[i] {
			case '(':
				level++
			case ')':
				level--
			}
			if level == 0 {
				end = i
				break
			}
		}
		if end < 1 {
			return "", errors.New("TUN 逻辑条件的括号不匹配")
		}
		child, err := mapCondition(children[1:end], false, depth+1, replace)
		if err != nil {
			return "", err
		}
		parts = append(parts, "("+child+")")
		children = strings.TrimSpace(children[end+1:])
		if children != "" {
			if children[0] != ',' {
				return "", errors.New("TUN 逻辑条件之间需要逗号")
			}
			children = strings.TrimSpace(children[1:])
			if children == "" {
				return "", errors.New("缺少 TUN 逻辑子条件")
			}
		}
	}
	if len(parts) == 0 || kind == "NOT" && len(parts) != 1 {
		return "", errors.New("无效的 TUN 逻辑条件数量")
	}
	return kind + ",(" + strings.Join(parts, ",") + ")" + suffix, nil
}

func (plan tunRulePlan) config(data []byte, iface string, socks, dnsPort int, reserve func() (int, error)) ([]byte, platform.TUNPolicy, error) {
	if iface == "" {
		return nil, platform.TUNPolicy{}, errors.New("缺少物理网络适配器")
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, platform.TUNPolicy{}, errors.New("无法读取生成的 TUN 配置")
	}
	dns, ok := cfg["dns"].(map[string]any)
	if !ok {
		return nil, platform.TUNPolicy{}, errors.New("缺少 DNS 配置")
	}
	dns["listen"] = loopback(dnsPort)
	cfg["interface-name"] = iface
	// A WireGuard proxy behind an in-process bridge must dial loopback even
	// when every other outbound is pinned to the physical adapter.
	proxies, _ := cfg["proxies"].([]any)
	var loop string
	for _, v := range proxies {
		proxy, _ := v.(map[string]any)
		host, _ := proxy["server"].(string)
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			continue
		}
		if loop == "" {
			adapters, err := net.Interfaces()
			if err != nil {
				return nil, platform.TUNPolicy{}, err
			}
			for _, adapter := range adapters {
				if adapter.Flags&net.FlagLoopback != 0 {
					loop = adapter.Name
					break
				}
			}
			if loop == "" {
				return nil, platform.TUNPolicy{}, errors.New("未找到本机环回接口")
			}
		}
		proxy["interface-name"] = loop
	}
	cfg["tun"] = map[string]any{"enable": false}
	listeners, _ := cfg["listeners"].([]any)
	addListener := func(name string, port int) {
		listeners = append(listeners, map[string]any{"name": name, "type": "socks", "listen": "127.0.0.1", "port": port, "udp": true})
	}
	baseListenerCount := len(listeners)
	addListener("yg-tun-socks", socks)
	policy := platform.TUNPolicy{Predicates: plan.predicates}
	for i := 0; i < plan.classCount; i++ {
		port, err := reserve()
		if err != nil {
			return nil, policy, err
		}
		policy.Ports = append(policy.Ports, port)
		addListener(tunClassName(i), port)
	}
	if len(plan.rules) > 0 {
		cfg["sub-rules"] = map[string]any{"yg-tun-policy": plan.rules}
		for _, v := range listeners[baseListenerCount:] {
			v.(map[string]any)["rule"] = "yg-tun-policy"
		}
	}
	cfg["listeners"] = listeners
	out, err := yaml.Marshal(cfg)
	return out, policy, err
}

type tunRulePlan struct {
	predicates []platform.TUNPredicate
	rules      []string
	classCount int
}

func tunClassName(i int) string { return "yg-tun-app-" + strconv.Itoa(i+1) }
func planTUNRules(source []string) (tunRulePlan, error) {
	var plan tunRulePlan
	index := make(map[platform.TUNPredicate]int)
	for _, line := range source {
		_, err := mapCondition(line, true, 0, func(p platform.TUNPredicate) (string, error) {
			// Mihomo matches exact names, paths and globs case-insensitively.
			if _, exists := index[p]; !exists {
				if strings.HasPrefix(p.Kind, "PROCESS-") && !strings.HasSuffix(p.Kind, "-REGEX") {
					for i, prior := range plan.predicates {
						same := strings.EqualFold(p.Value, prior.Value)
						if strings.HasSuffix(p.Kind, "-WILDCARD") {
							same = strings.ToLower(p.Value) == strings.ToLower(prior.Value)
						}
						if p.Kind == prior.Kind && same {
							index[p] = i
							return "", nil
						}
					}
				}
				if len(plan.predicates) >= 64 {
					return "", errors.New("TUN 入口条件超过 64 个")
				}
				index[p] = len(plan.predicates)
				plan.predicates = append(plan.predicates, p)
			}
			return "", nil
		})
		if err != nil {
			return plan, err
		}
	}
	classes, err := platform.TUNClasses(plan.predicates)
	if err != nil {
		return plan, err
	}
	if len(classes) > 0 {
		tags := make([][]string, len(plan.predicates))

		for i, cls := range classes {
			name := tunClassName(i)
			for _, predicate := range cls {
				tags[predicate] = append(tags[predicate], name)
			}
		}
		rewritten := make([]string, 0, len(source))
		size := 0
		for _, line := range source {
			newRule, err := mapCondition(line, true, 0, func(p platform.TUNPredicate) (string, error) {
				n, exists := index[p]
				if !exists || len(tags[n]) == 0 {
					return "", errors.New("缺少 TUN 入口分类")
				}
				return "IN-NAME," + strings.Join(tags[n], "/"), nil
			})
			if err != nil {
				return plan, err
			}
			size += len(newRule)
			if size > 32<<20 {
				return plan, errors.New("TUN 规则展开后超过 32 MiB")
			}
			rewritten = append(rewritten, newRule)
		}
		plan.rules = rewritten
		plan.classCount = len(classes)
	}
	return plan, nil
}
