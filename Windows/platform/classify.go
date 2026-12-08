package platform

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// TUNPredicate.Value is matched against the original TUN packet or process metadata.
type TUNPredicate struct{ Kind, Value string }
type TUNPolicy struct {
	Predicates []TUNPredicate
	Ports      []int // One loopback SOCKS listener for each nonempty class returned by TUNClasses.
}

func (p TUNPredicate) rule() (string, error) {
	if p.Value == "" || len(p.Value) > 512 || !utf8.ValidString(p.Value) || strings.TrimSpace(p.Value) != p.Value || strings.IndexFunc(p.Value, unicode.IsControl) >= 0 {
		return "", errors.New("invalid or oversized TUN ingress predicate")
	}
	value := p.Value
	switch p.Kind {
	case "SRC-IP-CIDR":
		prefix, e := netip.ParsePrefix(value)
		if e != nil {
			return "", errors.New("invalid TUN source CIDR")
		}
		value = prefix.Masked().String()
	case "SRC-PORT":
		if _, e := sourcePorts(value); e != nil {
			return "", e
		}
		// A comma is a rule delimiter in classical providers. Mihomo accepts
		// slash-delimited port lists with exactly the same range semantics.
		value = strings.ReplaceAll(value, ",", "/")
	case "PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD":
		if strings.Contains(value, ",") {
			return "", errors.New("comma in literal process predicate")
		}
	case "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX":
		var e error
		value, e = boundedRegex(value)
		if e != nil {
			return "", e
		}
	default:
		return "", errors.New("unsupported TUN ingress predicate kind")
	}
	return p.Kind + "," + value, nil
}

// Mihomo runs regexp2 without a timeout. Accept fixed-width alternatives and
// at most one variable-width atom, without lookarounds, backreferences or repeated groups.
func boundedRegex(pattern string) (string, error) {
	unsupported := errors.New("TUN 进程正则超出安全子集，请简化表达式或使用本地代理模式")
	if _, e := regexp.Compile(pattern); e != nil {
		return "", unsupported
	}
	raw := pattern
	flags := ""
	for _, prefix := range []string{"(?i)", "(?-i)"} {
		if strings.HasPrefix(raw, prefix) {
			flags = prefix
			raw = raw[len(prefix):]
			break
		}
	}
	// MatchString searches anywhere. An initial .* therefore adds no matches.
	if strings.HasPrefix(raw, ".*") {
		raw = raw[2:]
	}
	if raw == "" {
		return "^", nil
	}
	depth, alternatives, variableEnd := 0, 0, -1
	inClass, topAlternative := false, false
	atom := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '\\' {
			i++
			if i >= len(raw) {
				return "", unsupported
			}
			x := raw[i]
			if (x >= '0' && x <= '9') || (x >= 'A' && x <= 'Z' || x >= 'a' && x <= 'z') && !strings.ContainsRune("dDsSwWbBAztnrf", rune(x)) {
				return "", unsupported
			}
			atom = !strings.ContainsRune("bBAz", rune(x))
			continue
		}
		if inClass {
			if c == '[' {
				return "", unsupported
			}
			if c == ']' {
				inClass = false
				atom = true
			}
			continue
		}
		switch c {
		case '[':
			inClass = true
		case '(':
			depth++
			atom = false
			if strings.HasPrefix(raw[i:], "(?") {
				if !strings.HasPrefix(raw[i:], "(?:") {
					return "", unsupported
				}
				i += 2
			}
		case ')':
			depth--
			atom = false
		case '^', '$':
			atom = false
		case '|':
			alternatives++
			atom = false
			topAlternative = topAlternative || depth == 0
			if alternatives > 4 {
				return "", unsupported
			}
		case '?', '*', '+', '{':
			if !atom {
				return "", unsupported
			}
			variable := true
			if c == '{' {
				end := strings.IndexByte(raw[i:], '}')
				if end < 2 {
					return "", unsupported
				}
				lo, hi, comma := strings.Cut(raw[i+1:i+end], ",")
				n, e := strconv.Atoi(lo)
				if e != nil || n < 0 || n > 64 {
					return "", unsupported
				}
				variable = comma
				if comma && hi != "" {
					m, e := strconv.Atoi(hi)
					if e != nil || m < n || m > 64 {
						return "", unsupported
					}
					variable = m != n
				}
				i += end
			}
			if variable {
				if variableEnd >= 0 {
					return "", unsupported
				}
				variableEnd = i + 1
			}
			atom = false
		default:
			atom = true
		}
	}
	if inClass || depth != 0 {
		return "", unsupported
	}
	anchored := (strings.HasPrefix(raw, "^") || strings.HasPrefix(raw, `\A`)) && !topAlternative
	if variableEnd >= 0 && variableEnd != len(raw) && !anchored {
		return "", unsupported
	}
	result := flags + raw
	if _, e := regexp.Compile(result); e != nil {
		return "", unsupported
	}
	return result, nil
}

// TUNClasses returns predicate indices for each possible nonempty set of matches.
// Larger sets come first. A process matching A+B therefore reaches the A+B
// listener before either singleton; the user core applies the original rule order.
func TUNClasses(predicates []TUNPredicate) ([][]int, error) {
	if len(predicates) > 64 {
		return nil, errors.New("TUN supports at most 64 distinct ingress predicates")
	}
	var exactNames, exactPaths, patterns []int
	var ports [64][]portInterval
	var networks [64]netip.Prefix
	for i, p := range predicates {
		if _, e := p.rule(); e != nil {
			return nil, fmt.Errorf("TUN predicate %d: %w", i+1, e)
		}
		exact := p.Kind == "PROCESS-NAME" || p.Kind == "PROCESS-PATH"
		for _, q := range predicates[:i] {
			if p == q || exact && p.Kind == q.Kind && strings.EqualFold(p.Value, q.Value) {
				return nil, errors.New("duplicate TUN ingress predicate")
			}
		}
		switch p.Kind {
		case "SRC-PORT":
			ports[i], _ = sourcePorts(p.Value) // p.rule validated this value above.
		case "SRC-IP-CIDR":
			prefix, _ := netip.ParsePrefix(p.Value)
			networks[i] = prefix.Masked()
		case "PROCESS-NAME":
			exactNames = append(exactNames, i)
		case "PROCESS-PATH":
			exactPaths = append(exactPaths, i)
		default:
			patterns = append(patterns, i)
		}
	}
	classes := [][]int{{}}
	for _, i := range exactNames {
		classes = append(classes, []int{i})
	}
	// Mihomo's Windows lookup assigns Process = filepath.Base(ProcessPath).
	// A known exact path has one basename, even when several exact names exist.
	for _, i := range exactPaths {
		path := predicates[i].Value
		base := path[strings.LastIndexAny(path, `/\`)+1:]
		class := []int{i}
		for _, j := range exactNames {
			if strings.EqualFold(base, predicates[j].Value) {
				class = append(class, j)
				break
			}
		}
		classes = append(classes, class)
	}
	for _, i := range patterns {
		if len(classes)*2 > 65 {
			return nil, errors.New("TUN 进程匹配组合超过 64 个，请简化规则或使用本地代理模式")
		}
		for _, class := range classes {
			add := append([]int(nil), class...)
			classes = append(classes, append(add, i))
		}
	}
	// Source ports, source addresses and process identity are independent.
	for _, axis := range [][]uint64{portClasses(&ports), cidrClasses(&networks)} {
		if len(axis) == 1 {
			continue
		}
		if len(classes)*len(axis) > 65 {
			return nil, errors.New("TUN 源地址、端口与进程匹配组合超过 64 个，请简化规则或使用本地代理模式")
		}
		base := classes
		for _, mask := range axis[1:] {
			for _, existing := range base {
				add := append([]int(nil), existing...)
				for j := range predicates {
					if mask&(uint64(1)<<j) != 0 {
						add = append(add, j)
					}
				}
				classes = append(classes, add)
			}
		}
	}
	for _, class := range classes {
		sort.Ints(class)
	}
	classes = classes[1:]
	sort.SliceStable(classes, func(i, j int) bool { return len(classes[i]) > len(classes[j]) })
	return classes, nil
}
