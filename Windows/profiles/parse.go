package profiles

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const maxInput = 16 << 20

type obj = map[string]any

func yamlValue(raw []byte) (any, error) {
	if len(raw) == 0 || len(raw) > maxInput || !utf8.Valid(raw) {
		return nil, errors.New("profile must be UTF-8 and at most 16 MiB")
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc, tail yaml.Node
	if dec.Decode(&doc) != nil || len(doc.Content) != 1 || dec.Decode(&tail) != io.EOF {
		return nil, errors.New("expected one valid YAML document")
	}
	// Count alias expansion before Decode resolves anchors and merge keys.
	left := 250000
	var walk func(*yaml.Node, int) bool
	walk = func(n *yaml.Node, depth int) bool {
		left--
		if left < 0 || depth > 32 || n.Kind == yaml.MappingNode && len(n.Content) > 2048 {
			return false
		}
		if n.Kind == yaml.AliasNode {
			return n.Alias != nil && walk(n.Alias, depth+1)
		}
		switch n.ShortTag() {
		case "!!map", "!!seq", "!!str", "!!int", "!!float", "!!bool", "!!null", "!!merge":
		default:
			return false
		}
		for i, c := range n.Content {
			if n.Kind == yaml.MappingNode && i%2 == 0 && c.ShortTag() != "!!str" && c.ShortTag() != "!!merge" {
				return false
			}
			if !walk(c, depth+1) {
				return false
			}
		}
		// Credentials have string semantics even when an unquoted YAML scalar
		// resembles an octal number. Keep its spelling instead of converting it.
		if n.Kind == yaml.MappingNode {
			for i := 0; i < len(n.Content); i += 2 {
				if !in(n.Content[i].Value, "password psk uuid token auth auth-str short-id obfs-password private-key-passphrase") {
					continue
				}
				v := n.Content[i+1]
				if v.Kind == yaml.AliasNode {
					v = v.Alias
				}
				if v != nil && v.Kind == yaml.ScalarNode && in(v.ShortTag(), "!!int !!float !!bool") {
					copyNode := *v
					copyNode.Tag = "!!str"
					n.Content[i+1] = &copyNode
				}
			}
		}
		return true
	}
	if !walk(doc.Content[0], 0) {
		return nil, errors.New("YAML exceeds limits or contains an unsafe tag or key")
	}
	var value any
	if doc.Content[0].Decode(&value) != nil {
		return nil, errors.New("invalid YAML mapping or duplicate key")
	}
	return value, nil
}

func cleanText(s string, limit int) bool {
	return len(s) > 0 && len(s) <= limit && !strings.ContainsFunc(s, unicode.IsControl)
}
func validName(s string) bool {
	return cleanText(s, 256) && strings.TrimSpace(s) == s && !strings.Contains(s, ",")
}
func str(m obj, k string) string { s, _ := m[k].(string); return s }
func integer(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case string:
		i, e := strconv.Atoi(n)
		return i, e == nil
	}
	return 0, false
}
func in(value, words string) bool {
	return strings.Contains(" "+words+" ", " "+value+" ") && value != "" && !strings.Contains(value, " ")
}
func hostValid(s string) bool {
	if a, e := netip.ParseAddr(s); e == nil {
		return a.Zone() == "" && !a.Unmap().IsMulticast() && !a.Unmap().IsUnspecified()
	}
	return ValidHostname(s)
}

// ValidHostname accepts DNS labels only. Callers validate IP literals separately.
func ValidHostname(s string) bool {
	if !cleanText(s, 253) || strings.ContainsAny(s, "/:") {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if r != '-' && !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') {
				return false
			}
		}
	}
	return strings.ContainsAny(strings.ToLower(labels[len(labels)-1]), "abcdefghijklmnopqrstuvwxyz")
}
func webURL(s string, https bool) (*url.URL, error) {
	u, e := url.Parse(s)
	if e != nil || !cleanText(s, 8192) || u.User != nil || !hostValid(u.Hostname()) || (u.Scheme != "https" && (https || u.Scheme != "http")) {
		return nil, errors.New("invalid HTTP(S) URL")
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return nil, errors.New("invalid URL port")
		}
	}
	return u, nil
}
func maps(v any, limit int) ([]obj, error) {
	if v == nil {
		return nil, nil
	}
	seq, ok := v.([]any)
	if !ok || len(seq) > limit {
		return nil, errors.New("invalid profile entry list or too many entries")
	}
	out := make([]obj, 0, len(seq))
	for i, v := range seq {
		m, ok := v.(obj)
		if !ok {
			return nil, fmt.Errorf("entry %d must be a mapping", i+1)
		}
		out = append(out, m)
	}
	return out, nil
}
func texts(v any, limit int) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	seq, ok := v.([]any)
	if !ok || len(seq) > limit {
		return nil, errors.New("invalid string list or too many entries")
	}
	out := make([]string, 0, len(seq))
	for _, v := range seq {
		s, ok := v.(string)
		if !ok || !cleanText(s, 8192) {
			return nil, errors.New("invalid list item")
		}
		out = append(out, s)
	}
	return out, nil
}
