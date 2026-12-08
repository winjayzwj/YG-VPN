package account

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"

	"net/netip"
	"regexp"
	"strings"
	"ygvpn/windows/profiles"

	"gopkg.in/yaml.v3"
)

const maxYAML = 16 << 20

var nodeIDRE = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

type nodePackage struct {
	Version          int             `json:"version"`
	NodeID           string          `json:"nodeID"`
	Name             string          `json:"name"`
	RegionCode       string          `json:"regionCode,omitempty"`
	WireGuardConfig  string          `json:"wireGuardConfig"`
	ExtraProxiesYAML string          `json:"extraProxiesYAML,omitempty"`
	Relay            json.RawMessage `json:"relay,omitempty"`
	ProtocolType     string          `json:"protocolType,omitempty"`
	EndpointHost     string          `json:"endpointHost,omitempty"`
	EndpointPort     *int            `json:"endpointPort,omitempty"`
}
type wireNode struct {
	ID, Name, RegionCode, ServerLabel, ExitIP, Status, WireGuardConfig, ExtraProxiesYAML, ProtocolType, EndpointHost string
	LatencyMs, EndpointPort                                                                                          *int
	IsDefault                                                                                                        bool
	Protocols                                                                                                        []string
	MonthlyQuotaBytes                                                                                                uint64
	MonthlyTraffic, Relay                                                                                            json.RawMessage
}
type wireSubscription struct {
	ID, Name, RawYaml, ContentHash, UpdatedAt, ExpireAt string
	ProxyCount, GroupCount, RuleCount                   int
	UploadBytes, DownloadBytes, TotalBytes              uint64
}

func hash(raw string) string { sum := sha256.Sum256([]byte(raw)); return hex.EncodeToString(sum[:]) }

// Fully issued configurations use the peer already provisioned for that node.
// Public templates get the device key whose public half was registered at login.
func completeWG(raw string, key []byte, tunnelIP string) (string, bool) {
	if strings.TrimSpace(raw) == "" {
		return "", true
	}
	lines := strings.Split(strings.TrimPrefix(strings.ReplaceAll(raw, "\r\n", "\n"), "\uFEFF"), "\n")
	idx := -1
	iface := false
	hasKey, hasAddress, hasPeer := false, false, false
	for i, l := range lines {
		clean := strings.TrimSpace(strings.SplitN(l, "#", 2)[0])
		if strings.HasPrefix(clean, "[") {
			iface = strings.EqualFold(clean, "[Interface]")
			if iface {
				idx = i
			}
			hasPeer = hasPeer || strings.EqualFold(clean, "[Peer]")
			continue
		}
		k, v, ok := strings.Cut(clean, "=")
		if !ok || !iface {
			continue
		}
		if strings.TrimSpace(v) != "" {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "privatekey":
				hasKey = true
			case "address":
				hasAddress = true
			}
		}
	}
	if !hasPeer {
		return "", false
	}
	if hasKey && hasAddress {
		return raw, true
	}
	ip, err := netip.ParseAddr(tunnelIP)
	if err != nil {
		p, e := netip.ParsePrefix(tunnelIP)
		if e != nil {
			return "", false
		}
		ip = p.Addr()
	}
	if len(key) != 32 || !ip.IsValid() {
		return "", false
	}
	header := []string{"PrivateKey = " + base64.StdEncoding.EncodeToString(key), "Address = " + netip.PrefixFrom(ip, ip.BitLen()).String()}
	if idx < 0 {
		return strings.Join(append([]string{"[Interface]"}, header...), "\n") + "\n" + raw, true
	}
	out := make([]string, 0, len(lines)+2)
	iface = false
	for i, l := range lines {
		if i == idx {
			iface = true
			out = append(out, l)
			out = append(out, header...)
			continue
		}
		line := strings.TrimSpace(l)
		if strings.HasPrefix(line, "[") {
			iface = false
		}
		if iface {
			k, _, _ := strings.Cut(line, "=")
			if strings.EqualFold(strings.TrimSpace(k), "PrivateKey") || strings.EqualFold(strings.TrimSpace(k), "Address") {
				continue
			}
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n"), true
}

func cloudSources(nodes []wireNode, subs []wireSubscription, key []byte, d device, previous []source) []source {
	result := make([]source, 0, len(nodes)+len(subs))
	seen := map[string]bool{}
	prev := map[string]source{}
	for _, entry := range previous {
		prev[entry.ID] = entry
	}
	for _, n := range nodes {
		id := "node:" + n.ID
		if !nodeIDRE.MatchString(n.ID) || strings.Contains(n.ID, "..") || n.ID == "." || seen[id] || n.Status == "offline" {
			continue
		}
		seen[id] = true
		info := SourceInfo{ID: id, Name: n.Name, Format: "ygnode", Kind: "node", Status: n.Status, IsDefault: n.IsDefault, RegionCode: n.RegionCode, ServerLabel: n.ServerLabel, ExitIP: n.ExitIP, LatencyMs: n.LatencyMs, Protocols: n.Protocols, MonthlyQuotaBytes: n.MonthlyQuotaBytes, MonthlyTraffic: n.MonthlyTraffic}
		entry := source{SourceInfo: info}
		wg, valid := completeWG(n.WireGuardConfig, key, d.TunnelIP)
		if n.Status == "online" && (valid && wg != "" || strings.TrimSpace(n.ExtraProxiesYAML) != "") {
			data, err := json.Marshal(nodePackage{Version: 1, NodeID: n.ID, Name: n.Name, RegionCode: n.RegionCode, WireGuardConfig: wg, ExtraProxiesYAML: n.ExtraProxiesYAML, Relay: n.Relay, ProtocolType: n.ProtocolType, EndpointHost: n.EndpointHost, EndpointPort: n.EndpointPort})
			if err == nil {
				raw := string(data)
				if old, ok := prev[id]; ok && old.Data == raw {
					entry.Data = old.Data
					entry.ContentHash = old.ContentHash
				} else if _, err := profiles.Compile(data, profiles.DefaultOptions()); err == nil {
					entry.Data = raw
					entry.ContentHash = hash(raw)
				}
			}
		}
		if entry.Data == "" && n.Status == "online" {
			entry.Issue = "节点配置不可用，请联系管理员"
		}
		result = append(result, entry)
	}
	for _, v := range subs {
		id := "cloud:" + v.ID
		if !nodeIDRE.MatchString(v.ID) || strings.Contains(v.ID, "..") || v.ID == "." || seen[id] {
			continue
		}
		seen[id] = true
		info := SourceInfo{ID: id, Name: v.Name, Kind: "cloud", Format: "yaml", UpdatedAt: v.UpdatedAt, UploadBytes: v.UploadBytes, DownloadBytes: v.DownloadBytes, TotalBytes: v.TotalBytes, ExpireAt: v.ExpireAt}
		old, found := prev[id]
		if found && v.RawYaml == old.Data {
			info.ProxyCount, info.GroupCount, info.RuleCount, info.ContentHash = old.ProxyCount, old.GroupCount, old.RuleCount, old.ContentHash
		} else if err := inspectYAML(v.RawYaml, &info); err != nil {
			if found {
				old.Issue = "云端配置无效，正在使用上次同步的订阅"
				result = append(result, old)
			}
			continue
		}
		result = append(result, source{SourceInfo: info, Data: v.RawYaml})
	}
	return result
}

func inspectYAML(raw string, info *SourceInfo) error {
	if len(raw) == 0 || len(raw) > maxYAML {
		return bad("订阅须为 16 MiB 以内的 Clash YAML")
	}
	result, err := profiles.Compile([]byte(raw), profiles.DefaultOptions())
	if err != nil || result.Format != "clash" {
		return bad("订阅不包含可用的 Clash 配置")
	}
	var doc struct {
		Proxies []yaml.Node
		Groups  []yaml.Node `yaml:"proxy-groups"`
		Rules   []yaml.Node
	}
	if err = yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return bad("无法读取订阅列表")
	}
	info.ContentHash = hash(raw)
	info.ProxyCount, info.GroupCount, info.RuleCount = len(doc.Proxies), len(doc.Groups), len(doc.Rules)
	return nil
}
