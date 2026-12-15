package profiles

import (
	"encoding/json"
	"errors"
	"fmt"
	stdmaps "maps"
	"strings"

	"gopkg.in/yaml.v3"
)

// Data is an explicitly exported credential-bearing file, excluded from UI summaries.
// Groups contains the node's locally known, directly containing subscription groups.
type NamedNode struct {
	Name     string   `json:"name"`
	Groups   []string `json:"groups,omitempty"`
	Provider string   `json:"provider,omitempty"`
	Data     []byte   `json:"-"`
}

var keepYAML = errors.New("请保留原订阅为 .yaml，以保留订阅规则、动态节点、代理组或链式代理")

// SplitNodes explicitly extracts independent local proxies, including inline provider
// payloads. Retain the source YAML for rules, remote providers, live group selection
// and refreshes. A dependent dialer cannot be flattened into a node fallback group.
func SplitNodes(raw []byte) ([]NamedNode, error) {
	_, doc, _, e := decodeSource(raw)
	if e != nil {
		return nil, e
	}
	if doc == nil {
		return nil, errors.New("批量导入需要 Clash YAML")
	}
	declaredGroups, _ := maps(doc["proxy-groups"], 200)
	d := newData()
	r := Result{}
	// Capture display names before normalization reserves runtime action/group names.
	static, e := maps(doc["proxies"], 1000)
	if e != nil {
		return nil, e
	}
	display := make([]string, 0, len(static))
	for _, p := range static {
		display = append(display, str(p, "name"))
	}
	if e = d.subscription(doc, DefaultOptions(), &r); e != nil {
		return nil, e
	}
	displayByTag := map[string]string{}
	for _, original := range display {
		displayByTag[d.names[original]] = original
	}
	d.populateGroups(&r)
	if d.filterErr != nil {
		return nil, d.filterErr
	}
	groupsByTag := map[string][]string{}
	if len(declaredGroups) > 0 {
		for _, g := range d.groups {
			name := str(g, "name")
			for _, member := range r.GroupDetails[name].All {
				groupsByTag[member] = append(groupsByTag[member], name)
			}
		}
	}
	var nodes []NamedNode
	seen := map[string]bool{}
	totalBytes := 0
	add := func(p obj, display, provider string) error {
		if len(nodes) >= 1000 {
			return errors.New("批量导入最多支持 1000 个节点")
		}
		if dialer := str(p, "dialer-proxy"); dialer != "" && dialer != "DIRECT" {
			return keepYAML
		}
		if seen[display] {
			return errors.New("节点显示名称重复，无法安全覆盖，请保留订阅为 .yaml")
		}
		seen[display] = true
		data, e := encodeNode(bundle{Name: display}, []obj{p})
		if e != nil {
			return e
		}
		totalBytes += len(data)
		if totalBytes > 2*maxInput {
			return errors.New("导出节点包总大小超限")
		}
		node := NamedNode{Name: display, Data: data, Provider: provider, Groups: groupsByTag[str(p, "name")]}
		nodes = append(nodes, node)
		return nil
	}
	for _, p := range d.proxies {
		if e = add(p, displayByTag[str(p, "name")], ""); e != nil {
			return nil, e
		}
	}
	for _, provider := range sortedKeys(d.providers) {
		src := d.providers[provider].(obj)
		if str(src, "type") != "inline" {
			continue
		}
		ps, e := maps(src["payload"], 1000)
		if e != nil {
			return nil, e
		}
		for _, p := range ps {
			if e = add(p, str(p, "name"), provider); e != nil {
				return nil, e
			}
		}
	}
	if len(nodes) == 0 {
		return nil, keepYAML
	}
	return nodes, nil
}

// ExportNode returns a portable v1 package including credentials. A nonempty
// name is an explicit display-name override. Named selectors, routes and live
// provider updates belong in the source .yaml; SplitNodes is an explicit projection.
func ExportNode(raw []byte, name string) ([]byte, error) {
	b, doc, _, e := decodeSource(raw)
	if e != nil {
		return nil, e
	}
	name = strings.TrimSpace(name)
	if name != "" && !cleanText(name, 256) {
		return nil, errors.New("invalid export name")
	}
	d := newData()
	r := Result{}
	if doc == nil {
		if e := d.nodeBundle(b, DefaultOptions(), &r); e != nil {
			return nil, e
		}
		// The generated WireGuard outbound is already represented by wireGuardConfig.
		ps := d.proxies
		if strings.TrimSpace(b.WireGuardConfig) != "" {
			ps = ps[:len(ps)-1]
		}
		if b.NodeID == "" {
			b.NodeID = b.ID
		}
		b.ID = ""
		if name != "" {
			b.Name = name
		}
		if b.Name == "" {
			b.Name = r.EndpointHost
		}
		if b.ProtocolType == "" {
			b.ProtocolType = r.ProtocolType
		}
		if b.EndpointHost == "" {
			b.EndpointHost = r.EndpointHost
		}
		if b.EndpointPort == nil {
			b.EndpointPort = &r.EndpointPort
		}
		return encodeNode(b, ps)
	}
	if e = d.subscription(doc, DefaultOptions(), &r); e != nil {
		return nil, e
	}
	if len(d.proxies) != 1 || len(d.providers)+len(d.ruleProviders) > 0 || len(d.groups) != 1 {
		return nil, keepYAML
	}
	p, g := d.proxies[0], d.groups[0]
	members, _ := g["proxies"].([]string)
	if str(g, "type") != "select" || len(members) != 1 || members[0] != str(p, "name") || g["filter"] != nil || g["exclude-filter"] != nil || g["exclude-type"] != nil {
		return nil, keepYAML
	}
	for _, rule := range d.rules {
		if rule != "MATCH,"+str(g, "name") && rule != "MATCH,"+str(p, "name") {
			return nil, keepYAML
		}
	}
	if dialer := str(p, "dialer-proxy"); dialer != "" && dialer != "DIRECT" {
		return nil, keepYAML
	}
	if name == "" {
		for original, tag := range d.names {
			if tag == str(p, "name") {
				name = original
				break
			}
		}
	}
	return encodeNode(bundle{Name: name}, d.proxies)
}

func encodeNode(b bundle, ps []obj) ([]byte, error) {
	version := 1
	b.Version = &version
	b.ExtraProxiesYAML = ""
	if len(ps) > 0 {
		text, e := portableProxyList(ps)
		if e != nil {
			return nil, e
		}
		b.ExtraProxiesYAML = text
		if b.ProtocolType == "" {
			b.ProtocolType = str(ps[0], "type")
		}
		if b.EndpointHost == "" {
			b.EndpointHost = str(ps[0], "server")
		}
		if b.EndpointPort == nil {
			port, _ := integer(ps[0]["port"])
			b.EndpointPort = &port
		}
	}
	data, e := json.MarshalIndent(b, "", "  ")
	if e != nil {
		return nil, errors.New("cannot encode node package")
	}
	if len(data)+1 > maxInput {
		return nil, errors.New("exported node exceeds 16 MiB")
	}
	return append(data, '\n'), nil
}

func portableProxyList(ps []obj) (string, error) {
	// The macOS v1 reader requires each item to begin with exactly "  - name:"
	// and reads that first scalar without expanding YAML escape sequences.
	var out strings.Builder
	renames := map[string]string{}
	occupied := map[string]bool{}
	for _, p := range ps {
		occupied[str(p, "name")] = true
	}
	for i, p := range ps {
		name := str(p, "name")
		if strings.ContainsAny(name, "\u2028\u2029\ufeff") || strings.Contains(name, "'") && strings.ContainsAny(name, "\u0022\\") {
			tag := fmt.Sprintf("YG-Node-%d", i+1)
			for occupied[tag] {
				tag += "-"
			}
			renames[name] = tag
			occupied[tag] = true
		}
	}
	for _, p := range ps {
		name := str(p, "name")
		if n := renames[name]; n != "" {
			name = n
		}
		quote := "'"
		if strings.Contains(name, "'") {
			quote = "\""
		}
		out.WriteString("  - name: " + quote + name + quote + "\n")
		fields := stdmaps.Clone(p)
		delete(fields, "name")
		if replacement := renames[str(fields, "dialer-proxy")]; replacement != "" {
			fields["dialer-proxy"] = replacement
		}
		data, e := yaml.Marshal(fields)
		if e != nil {
			return "", errors.New("cannot encode portable proxy")
		}
		for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
			out.WriteString("    " + line + "\n")
		}
	}
	return out.String(), nil
}
