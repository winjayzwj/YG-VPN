// Package profiles compiles imported node and subscription data into a local Mihomo profile.
package profiles

type Rule struct {
	Kind   string `json:"kind"`
	Value  string `json:"value"`
	Action string `json:"action"`
}

type Options struct {
	Mode               string   `json:"mode"`
	Fallback           string   `json:"fallback"`
	RuleSource         string   `json:"ruleSource"`
	ProxyEnabled       bool     `json:"proxyEnabled"`
	SystemProxyEnabled bool     `json:"systemProxyEnabled"`
	TunEnabled         bool     `json:"tunEnabled"`
	AIAppsViaVPN       bool     `json:"aiAppsViaVPN"`
	MixedPort          int      `json:"mixedPort"`
	HTTPPort           int      `json:"httpPort"`
	SocksPort          int      `json:"socksPort"`
	Rules              []Rule   `json:"rules"`
	PolicyRules        []string `json:"policyRules,omitempty"`

	ProfileID            string            `json:"-"`
	ControlPlaneURL      string            `json:"-"`
	ControllerAddr       string            `json:"-"`
	ControllerSecret     string            `json:"-"`
	BridgePort           int               `json:"-"`
	ProbePort            int               `json:"-"`
	GeoIPDat             bool              `json:"-"`
	SavedGroupSelections map[string]string `json:"-"`
}

func DefaultOptions() Options {
	return Options{Mode: "rule", Fallback: "proxy", RuleSource: "builtin", ProxyEnabled: true, AIAppsViaVPN: true, MixedPort: 7897,
		Rules: []Rule{{"cidr", "10.0.0.0/8", "direct"}, {"cidr", "172.16.0.0/12", "direct"}, {"cidr", "192.168.0.0/16", "direct"}, {"suffix", "local", "direct"}}}
}

// BridgePlan contains no credential paths. The engine supplies local SSH credentials.
type BridgePlan struct {
	Mode           string `json:"mode"`
	RemoteEndpoint string `json:"remoteEndpoint"`
	ListenPort     int    `json:"listenPort,omitempty"`
	Host           string `json:"host,omitempty"`
	User           string `json:"user,omitempty"`
	Port           int    `json:"port,omitempty"`
}

type groupMeta struct {
	explicit      []string
	includeAll    bool
	usesProviders bool
}

type Result struct {
	RequiredRuleProviders map[string]int `json:"-"`
	gateway               *providerGateway
	GroupDetails          map[string]GroupInfo `json:"groupDetails"`
	ProxyTypes            map[string]string    `json:"proxyTypes"`
	sources               []providerSource
	proxyDigests          map[string][32]byte
	proxyProvidersDigest  [32]byte
	ruleProvidersDigest   [32]byte
	groupMeta             map[string]groupMeta
	fingerprintsReady     bool
	Config                []byte      `json:"-"`
	Format                string      `json:"format"`
	Name                  string      `json:"name,omitempty"`
	NodeID                string      `json:"nodeID,omitempty"`
	RegionCode            string      `json:"regionCode,omitempty"`
	ProtocolType          string      `json:"protocolType,omitempty"`
	EndpointHost          string      `json:"endpointHost,omitempty"`
	EndpointPort          int         `json:"endpointPort,omitempty"`
	PrimaryGroup          string      `json:"primaryGroup"`
	Proxies               []string    `json:"proxies"`
	Groups                []string    `json:"groups"`
	Rules                 []string    `json:"rules"`
	Bridge                *BridgePlan `json:"-"`
}
