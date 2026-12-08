package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	"ygvpn/windows/platform"
	"ygvpn/windows/profiles"
)

func TestControllerAloneCannotAnnounceReady(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"version":"test"}`)
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &session{dir: t.TempDir(), ctx: ctx, control: controller{server.URL, "test", server.Client()}, process: &child{done: make(chan struct{})}}
	result := make(chan error, 1)
	go func() { result <- awaitReady(s) }()
	select {
	case err := <-result:
		t.Fatalf("returned before core initialization: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if err := os.WriteFile(filepath.Join(s.dir, platform.MihomoReadyFile), nil, 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ready core was not detected")
	}
}

func TestMixedPortNeedsUDPAndHTTPDoesNot(t *testing.T) {
	udp, err := net.ListenPacket("udp4", loopback(0))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	port := udp.LocalAddr().(*net.UDPAddr).Port
	if _, sockets, err := holdLoopbackPort(port, true); err == nil {
		for _, s := range sockets {
			s.Close()
		}
		t.Fatal("mixed port accepted an occupied UDP socket")
	} else if !strings.Contains(err.Error(), "UDP") {
		t.Fatalf("wrong conflict: %v", err)
	}
	// A failed mixed reservation must release TCP; HTTP can use it immediately.
	got, sockets, err := holdLoopbackPort(port, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sockets[0].Close()
	if got != port || len(sockets) != 1 {
		t.Fatalf("HTTP reservation returned port %d and %d sockets", got, len(sockets))
	}
}

func TestEngineAPIValidationAndDisconnectedState(t *testing.T) {
	e := &Engine{assets: t.TempDir(), status: Status{Phase: "stopped"}}
	mux := http.NewServeMux()
	e.Register(mux)
	for _, c := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", "status", "", 200}, {"POST", "status", "{}", 405}, {"GET", "missing", "", 404},
		{"POST", "relay", `{"privateKey":3}`, 400}, {"GET", "groups", "", 409}, {"GET", "diagnostics", "", 200},
	} {
		r := httptest.NewRequest(c.method, "/api/engine/"+c.path, strings.NewReader(c.body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != c.status || !json.Valid(w.Body.Bytes()) {
			t.Fatalf("%s %s: %d %q", c.method, c.path, w.Code, w.Body.String())
		}
	}
}
func TestRulesSearchAndPrivateControllerForwarding(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-only" {
			t.Errorf("missing authorization")
		}
		switch r.URL.Path {
		case "/rules":
			io.WriteString(w, `{"rules":[{"type":"DomainSuffix","payload":"docs.example","proxy":"DIRECT"},{"type":"Match","proxy":"YG"}]}`)
		case "/proxies":
			io.WriteString(w, `{"proxies":{"A":{"type":"Selector","all":["B"],"now":"B"},"B":{"type":"Vmess","password":"should-never-leave-core"}}}`)
		default:
			t.Errorf("unexpected controller endpoint %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	s := &session{ctx: context.Background(), control: controller{server.URL, "test-only", server.Client()}}
	e := &Engine{active: s}
	m := http.NewServeMux()
	e.Register(m)
	check := func(path string) string {
		w := httptest.NewRecorder()
		m.ServeHTTP(w, httptest.NewRequest("GET", "/api/engine/"+path, nil))
		if w.Code != 200 {
			t.Fatalf("%s status %d", path, w.Code)
		}
		return w.Body.String()
	}
	if b := check("rules?q=EXAMPLE"); !strings.Contains(b, "docs.example") || strings.Contains(b, "Match") {
		t.Fatal(b)
	}
	if b := check("groups"); strings.Contains(b, "Vmess") || !strings.Contains(b, "Selector") {
		t.Fatal(b)
	}
	if b := check("proxies"); strings.Contains(b, "should-never-leave-core") {
		t.Fatal("controller secret leaked")
	}
}
func TestCumulativeSamplesAccountBySourceOnce(t *testing.T) {
	now := time.Now()
	s := &session{profile: "node-1", lastSample: now}
	e := &Engine{active: s}
	var rx, tx int64
	e.SetStatsCallback(func(id string, r, w int64) {
		if id != "node-1" {
			t.Error(id)
		}
		rx += r
		tx += w
	})
	e.accountSample(s, 100, 500, now.Add(time.Second))
	e.accountSample(s, 99, 400, now.Add(2*time.Second))
	e.accountSample(s, 100, 500, now.Add(3*time.Second))
	e.accountSample(s, 120, 520, now.Add(4*time.Second))
	e.active = &session{profile: "node-2"}
	e.accountSample(s, 900, 901, now.Add(5*time.Second))
	if rx != 120 || tx != 520 {
		t.Fatalf("deltas %d %d", rx, tx)
	}
}
func userTUNConfig(raw []byte, iface string, socks, dns int, reserve func() (int, error)) ([]byte, platform.TUNPolicy, error) {
	var cfg struct{ Rules []string }
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, platform.TUNPolicy{}, err
	}
	rules, err := planTUNRules(cfg.Rules)
	if err != nil {
		return nil, platform.TUNPolicy{}, err
	}
	return rules.config(raw, iface, socks, dns, reserve)
}
func TestTUNIsolationAndRulePriority(t *testing.T) {
	raw := []byte("dns: {enable: true}\ntun: {enable: true}\nlisteners: [{name: probe}]\nrules: [\"DOMAIN,work.example,DIRECT\",\"PROCESS-NAME,ChatGPT.exe,YG\",\"PROCESS-NAME,chatgpt.exe,DIRECT\",\"MATCH,DIRECT\"]")
	out, apps, err := userTUNConfig(raw, "Ethernet", 12001, 12002, func() (int, error) { return 12003, nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(apps.Predicates) != 1 || apps.Predicates[0].Value != "ChatGPT.exe" {
		t.Fatalf("tags %#v", apps)
	}
	var cfg struct {
		DNS       struct{ Listen string }
		TUN       struct{ Enable bool }
		Interface string `yaml:"interface-name"`
		Listeners []struct {
			Name string
			Port int
		}
		Rules []string
		Sub   map[string][]string `yaml:"sub-rules"`
	}
	if err = yaml.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.TUN.Enable || cfg.Interface != "Ethernet" || cfg.DNS.Listen != "127.0.0.1:12002" || len(cfg.Listeners) != 3 {
		t.Fatal("unexpected TUN or listener settings")
	}
	if strings.Join(cfg.Sub["yg-tun-policy"], ";") != "DOMAIN,work.example,DIRECT;IN-NAME,yg-tun-app-1,YG;IN-NAME,yg-tun-app-1,DIRECT;MATCH,DIRECT" {
		t.Fatal(cfg.Sub)
	}
	if !strings.Contains(strings.Join(cfg.Rules, ";"), "PROCESS-NAME,ChatGPT.exe,YG") {
		t.Fatal("lost native process rules")
	}
}
func TestRelayDatagramFraming(t *testing.T) {
	remote, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	peer := atomic.Pointer[relayPeer]{}
	peer.Store(&relayPeer{addr: remote.LocalAddr().(*net.UDPAddr).AddrPort()})
	frame := []byte{0, 3, 9, 8, 7}
	relayDownload(bytes.NewReader(frame), local, &peer)
	remote.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 10)
	n, _, err := remote.ReadFromUDP(b)
	if err != nil || !bytes.Equal(b[:n], frame[2:]) {
		t.Fatalf("downstream frame %x %v", b[:n], err)
	}
}
func TestPinnedUDPSourceAndReply(t *testing.T) {
	loop := net.IPv4(127, 0, 0, 1)
	remote, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loop})
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	reserve, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loop})
	if err != nil {
		t.Fatal(err)
	}
	fixed := reserve.LocalAddr().(*net.UDPAddr).Port
	reserve.Close()
	endpoint, done, stop, err := setupUDPPinBridge(context.Background(), remote.LocalAddr().String(), fixed)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	addr := netip.MustParseAddrPort(endpoint)
	source, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loop})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	packet := make([]byte, 148)
	binary.LittleEndian.PutUint32(packet, 1)
	source.WriteToUDPAddrPort(packet, addr)
	remote.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 256)
	n, from, err := remote.ReadFromUDP(b)
	if err != nil || from.Port != fixed || !bytes.Equal(b[:n], packet) {
		t.Fatalf("unexpected pinned packet, %v", err)
	}
	remote.WriteToUDP([]byte("reply"), from)
	source.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = source.ReadFromUDP(b)
	if err != nil || string(b[:n]) != "reply" {
		t.Fatal("reply did not reach original socket", err)
	}
	stop()
	select {
	case <-done:
	default:
		t.Fatal("bridge still running after stop")
	}
}
func TestRejectBrokenGeoBeforeInstall(t *testing.T) {
	f := filepath.Join(t.TempDir(), "country.mmdb")
	if err := os.WriteFile(f, make([]byte, 128<<10), 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateGeo(f, "country.mmdb"); err == nil {
		t.Fatal("accepted missing MMDB marker")
	}
}

func TestTUNOverlappingProcessConditions(t *testing.T) {
	const pathRule = `PROCESS-PATH-WILDCARD,C:\Apps\*,proxy`
	rules := []string{
		"AND,((PROCESS-NAME,app.exe),(DOMAIN,priority.example)),first",
		"OR,((AND,((PROCESS-NAME,app.exe),(NOT,((PROCESS-NAME-REGEX,^app[0-9]?\\.exe$))))),(DOMAIN,second.example)),second",
		pathRule, "MATCH,DIRECT",
	}
	raw, err := yaml.Marshal(map[string]any{"dns": map[string]any{"enable": true}, "rules": rules})
	if err != nil {
		t.Fatal(err)
	}
	port := 12003
	out, policy, err := userTUNConfig(raw, "Ethernet", 12001, 12002, func() (int, error) { port++; return port, nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Predicates) != 3 {
		t.Fatal(policy)
	}
	classes, err := platform.TUNClasses(policy.Predicates)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Listeners []struct {
			Name, Rule string
			Port       int
		}
		Sub   map[string][]string `yaml:"sub-rules"`
		Rules []string
	}
	if err = yaml.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Rules, rules) {
		t.Fatal("native listener rules changed", cfg.Rules)
	}
	translated := cfg.Sub["yg-tun-policy"]
	if len(translated) != len(rules) {
		t.Fatal("rule priority changed", translated)
	}
	var tagSets [3][]string
	for i, cls := range classes {
		tag := "yg-tun-app-" + strconv.Itoa(i+1)
		listener := cfg.Listeners[i+1]
		if listener.Port != policy.Ports[i] || listener.Name != tag || listener.Rule != "yg-tun-policy" {
			t.Fatalf("unbound broker class %v", cls)
		}
		for _, p := range cls {
			tagSets[p] = append(tagSets[p], tag)
		}
	}
	if cfg.Listeners[0].Rule != "yg-tun-policy" {
		t.Fatal("unclassified process bypassed NOT rules")
	}
	tag := func(i int) string { return "IN-NAME," + strings.Join(tagSets[i], "/") }
	want := []string{"AND,((" + tag(0) + "),(DOMAIN,priority.example)),first",
		"OR,((AND,((" + tag(0) + "),(NOT,((" + tag(1) + "))))),(DOMAIN,second.example)),second", tag(2) + ",proxy", "MATCH,DIRECT"}
	if !slices.Equal(translated, want) {
		t.Fatalf("rule order or logical tree changed\ngot %q\nwant %q", translated, want)
	}
	// The service selects the most-specific tag. An app satisfying all
	// three predicates can fail the first domain condition and still hit the path rule.
	all := slices.IndexFunc(classes, func(c []int) bool { return len(c) == 3 })
	if all < 0 {
		t.Fatal("missing overlapping class")
	}
	name := "yg-tun-app-" + strconv.Itoa(all+1)
	for _, set := range tagSets {
		if !slices.Contains(set, name) {
			t.Fatalf("overlap missing from %v", set)
		}
	}
}

func TestTUNConditionParserTreatsRegexAsData(t *testing.T) {
	for _, kind := range []string{"PROCESS-PATH", "PROCESS-NAME", "PROCESS-PATH-WILDCARD", "PROCESS-NAME-WILDCARD", "PROCESS-PATH-REGEX", "PROCESS-NAME-REGEX"} {
		value := `C:\Program Files\(Suite)\app.exe`
		if strings.HasSuffix(kind, "-REGEX") {
			value = `^(App|Tool)[0-9]{1,2}\.exe$`
		}
		raw := "AND,((" + kind + "," + value + "),(DOMAIN-REGEX,(PROCESS-NAME,literal))),YG"
		var seen []platform.TUNPredicate
		got, err := mapCondition(raw, true, 0, func(p platform.TUNPredicate) (string, error) { seen = append(seen, p); return "IN-NAME,tag", nil })
		if err != nil || len(seen) != 1 || seen[0].Kind != kind || seen[0].Value != value || got != "AND,((IN-NAME,tag),(DOMAIN-REGEX,(PROCESS-NAME,literal))),YG" {
			t.Fatalf("%s: %q %#v %v", kind, got, seen, err)
		}
	}
}

func TestNoPartialClassificationOnLimit(t *testing.T) {
	var rules []string
	for i := 0; i < 8; i++ {
		rules = append(rules, "PROCESS-NAME-WILDCARD,*"+strconv.Itoa(i)+"*.exe,YG")
	}
	raw, _ := yaml.Marshal(map[string]any{"dns": map[string]any{"enable": true}, "rules": rules})
	out, _, err := userTUNConfig(raw, "Ethernet", 12001, 12002, func() (int, error) { t.Fatal("reserved a partial class plan"); return 0, nil })
	if err == nil || out != nil {
		t.Fatal("accepted incomplete process coverage")
	}
}

func TestTUNProviderCountMustMatchValidatedSnapshot(t *testing.T) {
	for _, c := range []struct {
		count   int
		success bool
	}{{2, true}, {1, false}, {0, false}} {
		terminated := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/providers/rules" {
				t.Error(r.URL.Path)
			}
			json.NewEncoder(w).Encode(map[string]any{"providers": map[string]any{"policy": map[string]int{"ruleCount": c.count}}})
		}))
		close(terminated)
		s := &session{ctx: context.Background(), control: controller{server.URL, "test", server.Client()}, process: &child{done: terminated}}
		err := awaitRuleProviders(s, map[string]int{"policy": 2})
		server.Close()
		if (err == nil) != c.success {
			t.Fatalf("loaded %d, err=%v", c.count, err)
		}
	}
}

func TestSourceMetadataRewritesOnlyIngressConditions(t *testing.T) {
	var got []platform.TUNPredicate
	tag := func(p platform.TUNPredicate) (string, error) {
		got = append(got, p)
		return "IN-NAME,tag-" + strconv.Itoa(len(got)), nil
	}
	cases := []struct{ raw, want string }{
		{"SRC-PORT,8000-8100/443,secure", "IN-NAME,tag-1,secure"},
		{"IP-CIDR6,2001:db8::/64,src,no-resolve,src", "IN-NAME,tag-2,src"},
		{"AND,((SRC-IP-CIDR,192.0.2.0/24),(OR,((NETWORK,TCP),(NOT,((IP-CIDR,198.51.100.0/24,src)))))),block", "AND,((IN-NAME,tag-3),(OR,((NETWORK,TCP),(NOT,((IN-NAME,tag-4)))))),block"},
		{"IP-CIDR,192.0.2.0/24,src,no-resolve", "IP-CIDR,192.0.2.0/24,src,no-resolve"},
		{"DOMAIN-REGEX,(SRC-PORT,443),src", "DOMAIN-REGEX,(SRC-PORT,443),src"},
	}
	for _, c := range cases {
		out, err := mapCondition(c.raw, true, 0, tag)
		if err != nil || out != c.want {
			t.Fatalf("%q => %q, %v", c.raw, out, err)
		}
	}
	want := []platform.TUNPredicate{{Kind: "SRC-PORT", Value: "8000-8100/443"}, {Kind: "SRC-IP-CIDR", Value: "2001:db8::/64"}, {Kind: "SRC-IP-CIDR", Value: "192.0.2.0/24"}, {Kind: "SRC-IP-CIDR", Value: "198.51.100.0/24"}}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected broker predicates %#v", got)
	}
}

func TestTUNSourceOverlapRetainsFirstMatch(t *testing.T) {
	source := []string{
		"AND,((SRC-PORT,443),(DOMAIN,one.example)),first",
		"IP-CIDR,192.0.2.0/24,second,src",
		"SRC-IP-CIDR,192.0.2.0/24,third",
		"SRC-PORT,443,fourth",
		"MATCH,DIRECT",
	}
	plan, err := planTUNRules(source)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.predicates) != 2 || plan.classCount != 3 {
		t.Fatalf("unexpected classes %v, %#v", plan.classCount, plan.predicates)
	}
	classes, err := platform.TUNClasses(plan.predicates)
	if err != nil {
		t.Fatal(err)
	}
	var tagged [2][]string
	for i, members := range classes {
		for _, idx := range members {
			tagged[idx] = append(tagged[idx], tunClassName(i))
		}
	}
	port := "IN-NAME," + strings.Join(tagged[0], "/")
	ip := "IN-NAME," + strings.Join(tagged[1], "/")
	want := []string{"AND,((" + port + "),(DOMAIN,one.example)),first", ip + ",second", ip + ",third", port + ",fourth", "MATCH,DIRECT"}
	if !slices.Equal(plan.rules, want) {
		t.Fatal(plan.rules)
	}
	data, _ := yaml.Marshal(map[string]any{"dns": map[string]any{"enable": true}, "rules": source})
	n := 10005
	out, _, err := plan.config(data, "ethernet", 10003, 10004, func() (int, error) { n++; return n, nil })
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct{ Rules []string }
	if err = yaml.Unmarshal(out, &cfg); err != nil || !slices.Equal(source, cfg.Rules) {
		t.Fatalf("local proxy policy changed: %v", err)
	}
}

func TestUnsupportedSourceModifiersFailBeforeReplacingConnection(t *testing.T) {
	for _, rule := range []string{"GEOIP,CN,DIRECT,src", "IP-ASN,64500,DIRECT,no-resolve,src", "RULE-SET,enterprise,DIRECT,src", "NOT,((IP-SUFFIX,1/8,src)),DIRECT", "AND,((IP-CIDR,192.0.2.0/24,SRC),(NETWORK,TCP)),DIRECT", "OR,((SRC-IP-ASN,64496),(NETWORK,TCP)),DIRECT"} {
		if _, err := planTUNRules([]string{rule}); err == nil {
			t.Fatalf("accepted unsupported source input %s", rule)
		}
	}
	runtimeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(runtimeDir, "mihomo.exe"), []byte("never launched"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := &session{profile: "existing"}
	status := Status{Running: true, Phase: "connected", StartedAt: time.Now()}
	e := &Engine{dir: runtimeDir, assets: runtimeDir, active: previous, status: status}
	opts := profiles.DefaultOptions()
	opts.TunEnabled = true
	raw := []byte("proxies: [{name: n, type: socks5, server: example.org, port: 1080}]\nrules: [\"GEOIP,CN,DIRECT,src\",\"MATCH,DIRECT\"]")
	err := e.Start(raw, opts)
	if err == nil || !strings.Contains(err.Error(), "GEOIP") || e.active != previous || e.Status() != status {
		t.Fatalf("expected source preflight rejection with previous session intact, got %v", err)
	}
}

func TestCloseGroupConnectionsSelective404AndBoundedConcurrency(t *testing.T) {
	var mu sync.Mutex
	var deleted []string
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32

	conns := make([]map[string]any, 0, 20)
	for i := 1; i <= 12; i++ {
		conns = append(conns, map[string]any{
			"id":     "ai-" + strconv.Itoa(i),
			"chains": []string{"JP-1", "AI", "GLOBAL"},
		})
	}
	// Duplicate ID, empty ID, special character ID, and unrelated group connections.
	conns = append(conns,
		map[string]any{"id": "ai-1", "chains": []string{"AI"}},
		map[string]any{"id": "   ", "chains": []string{"AI"}},
		map[string]any{"id": "id/with space", "chains": []string{"AI"}},
		map[string]any{"id": "gone-404", "chains": []string{"AI"}},
		map[string]any{"id": "media-1", "chains": []string{"US-1", "Media"}},
		map[string]any{"id": "direct-1", "chains": []string{"DIRECT"}},
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/connections" {
			json.NewEncoder(w).Encode(map[string]any{"connections": conns})
			return
		}
		if r.Method == http.MethodDelete {
			if r.URL.Path == "/connections" || r.URL.Path == "/connections/" {
				t.Errorf("forbidden global DELETE %s", r.URL.Path)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			inFlight.Add(-1)

			rawID := strings.TrimPrefix(r.URL.EscapedPath(), "/connections/")
			mu.Lock()
			deleted = append(deleted, rawID)
			mu.Unlock()
			if rawID == "gone-404" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	ctrl := controller{base: server.URL, secret: "secret", client: server.Client()}
	if err := ctrl.CloseGroupConnections(context.Background(), "AI"); err != nil {
		t.Fatalf("CloseGroupConnections failed: %v", err)
	}
	if maxInFlight.Load() > maxCloseConnectionConcurrency {
		t.Fatalf("concurrency %d exceeded limit %d", maxInFlight.Load(), maxCloseConnectionConcurrency)
	}
	slices.Sort(deleted)
	if len(deleted) != 14 {
		t.Fatalf("expected 14 unique deleted connections, got %d: %v", len(deleted), deleted)
	}
	if !slices.Contains(deleted, "id%2Fwith%20space") || !slices.Contains(deleted, "gone-404") {
		t.Fatalf("missing escaped or 404 id in %v", deleted)
	}
	for _, id := range deleted {
		if id == "media-1" || id == "direct-1" {
			t.Fatalf("closed unrelated connection %s", id)
		}
	}
}

func TestCloseGroupConnectionsGetFailureNeverGlobalDelete(t *testing.T) {
	var deleteCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleteCalls.Add(1)
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	ctrl := controller{base: server.URL, secret: "secret", client: server.Client()}
	if err := ctrl.CloseGroupConnections(context.Background(), "AI"); err == nil {
		t.Fatal("expected error when GET /connections fails")
	}
	if deleteCalls.Load() != 0 {
		t.Fatalf("expected 0 DELETE requests after GET failure, got %d", deleteCalls.Load())
	}
}

func TestSelectProxyClosesOnlyTargetGroupConnections(t *testing.T) {
	var mu sync.Mutex
	var events []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/AI":
			mu.Lock()
			events = append(events, "PUT:/proxies/AI")
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			mu.Lock()
			events = append(events, "GET:/connections")
			mu.Unlock()
			io.WriteString(w, `{"connections":[{"id":"c-ai","chains":["JP","AI"]},{"id":"c-media","chains":["US","Media"]}]}`)
		case r.Method == http.MethodDelete:
			mu.Lock()
			events = append(events, "DELETE:"+r.URL.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()

	s := &session{
		ctx:     context.Background(),
		profile: "sub-1",
		control: controller{base: server.URL, secret: "s", client: server.Client()},
	}
	e := &Engine{active: s}
	if err := e.SelectProxy(context.Background(), "AI", "JP"); err != nil {
		t.Fatalf("SelectProxy failed: %v", err)
	}
	mu.Lock()
	got := slices.Clone(events)
	mu.Unlock()
	want := []string{"PUT:/proxies/AI", "GET:/connections", "DELETE:/connections/c-ai"}
	if !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
}

func TestSelectedCacheOwnerLifecycle(t *testing.T) {
	cacheDir := t.TempDir()
	cachePath := filepath.Join(cacheDir, mihomoCacheDBFile)
	ownerPath := filepath.Join(cacheDir, selectedCacheOwnerFile)

	// 1. First subscription start clears any untrusted stale cache.db and writes owner token.
	if err := os.WriteFile(cachePath, []byte("stale-db"), 0600); err != nil {
		t.Fatal(err)
	}
	token1 := selectedCacheOwnerToken("sub-A", "Proxy", "hash-v1", map[string]string{"AI": "US", "Media": "JP"})
	if err := reconcileSelectedCache(cacheDir, token1); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatalf("expected stale cache.db removed on first owner mismatch, err=%v", err)
	}
	if raw, err := os.ReadFile(ownerPath); err != nil || string(raw) != token1 {
		t.Fatalf("owner file mismatch: %q %v", raw, err)
	}

	// 2. Same subscription + same content + same saved selections preserves cache.db across restart.
	if err := os.WriteFile(cachePath, []byte("fresh-sub-A-db"), 0600); err != nil {
		t.Fatal(err)
	}
	token1Again := selectedCacheOwnerToken("sub-A", "Proxy", "hash-v1", map[string]string{"Media": "JP", "AI": "US"})
	if token1Again != token1 {
		t.Fatal("token must be order-independent for map selections")
	}
	if err := reconcileSelectedCache(cacheDir, token1Again); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(cachePath); err != nil || string(raw) != "fresh-sub-A-db" {
		t.Fatalf("expected cache.db preserved for same owner, got %q %v", raw, err)
	}

	// Seed session dir and verify persistSelectedCache writes updated cache.db back.
	sessionDir := t.TempDir()
	if err := seedSessionSelectedCache(cacheDir, sessionDir, token1); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(sessionDir, mihomoCacheDBFile)); err != nil || string(raw) != "fresh-sub-A-db" {
		t.Fatalf("seeded cache.db mismatch: %q %v", raw, err)
	}
	if err := os.WriteFile(filepath.Join(sessionDir, mihomoCacheDBFile), []byte("updated-by-mihomo"), 0600); err != nil {
		t.Fatal(err)
	}
	s := &session{dir: sessionDir, cacheDir: cacheDir, cacheOwner: token1}
	s.persistSelectedCache()
	if raw, err := os.ReadFile(cachePath); err != nil || string(raw) != "updated-by-mihomo" {
		t.Fatalf("persisted cache.db mismatch: %q %v", raw, err)
	}

	// 3. Changing saved selections invalidates cache.db.
	tokenChangedSel := selectedCacheOwnerToken("sub-A", "Proxy", "hash-v1", map[string]string{"AI": "SG", "Media": "JP"})
	if err := reconcileSelectedCache(cacheDir, tokenChangedSel); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatal("expected cache.db removed when saved selections changed")
	}

	// 4. Switching subscription ID or config content invalidates cache.db.
	if err := os.WriteFile(cachePath, []byte("sub-A-db"), 0600); err != nil {
		t.Fatal(err)
	}
	tokenSubB := selectedCacheOwnerToken("sub-B", "Proxy", "hash-v1", map[string]string{"AI": "SG", "Media": "JP"})
	if err := reconcileSelectedCache(cacheDir, tokenSubB); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatal("expected cache.db removed when switching subscription")
	}
	if err := os.WriteFile(cachePath, []byte("sub-B-db"), 0600); err != nil {
		t.Fatal(err)
	}
	tokenConfigUpdated := selectedCacheOwnerToken("sub-B", "Proxy", "hash-v2", map[string]string{"AI": "SG", "Media": "JP"})
	if err := reconcileSelectedCache(cacheDir, tokenConfigUpdated); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatal("expected cache.db removed when subscription config changed")
	}

	// 5. Switching to single-node mode (empty owner) clears both cache.db and marker.
	if err := os.WriteFile(cachePath, []byte("sub-B-v2-db"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := reconcileSelectedCache(cacheDir, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatal("expected cache.db removed in single-node mode")
	}
	if _, err := os.Stat(ownerPath); !os.IsNotExist(err) {
		t.Fatal("expected .selected-cache-owner removed in single-node mode")
	}
}

func TestSessionCloseRestoresNetworkAfterProcessStopAndIsIdempotent(t *testing.T) {
	origFlush := flushDNSCache
	t.Cleanup(func() { flushDNSCache = origFlush })

	var order []string
	var mu sync.Mutex
	flushDNSCache = func() error {
		mu.Lock()
		order = append(order, "flush-dns")
		mu.Unlock()
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	proc := &child{
		done: done,
		stop: func() {
			listener.Close()
			mu.Lock()
			order = append(order, "stop-mihomo")
			mu.Unlock()
			close(done)
		},
	}
	s := &session{ctx: ctx, cancel: cancel, process: proc, dir: t.TempDir()}
	s.restoreProxy = func() error {
		// The saved proxy can use the same port that this session reused.
		conn, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
		if err == nil {
			conn.Close()
			t.Error("our listener still makes a stale system proxy look reachable during restore")
		}
		order = append(order, "restore-proxy")
		return nil
	}
	e := &Engine{active: s, status: Status{Running: true, Phase: "connected"}}
	if err := e.Stop(); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	// Closing the same session again must be a no-op.
	if err := s.close(); err != nil {
		t.Fatalf("second close failed: %v", err)
	}
	want := []string{"stop-mihomo", "restore-proxy", "flush-dns"}
	if !slices.Equal(order, want) {
		t.Fatalf("teardown order = %v, want %v", order, want)
	}
}

func TestDiagnosticsReportRebrandAndFields(t *testing.T) {
	e := &Engine{assets: t.TempDir(), status: Status{Phase: "connected", Running: true, TUN: true}}
	mux := http.NewServeMux()
	e.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/engine/diagnostics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var payload struct {
		Report string `json:"report"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(payload.Report, "意构加速 · ") || strings.Contains(payload.Report, "YG VPN") {
		t.Fatalf("unexpected report header: %q", payload.Report)
	}
	if !strings.Contains(payload.Report, "TUN 运行中") || !strings.Contains(payload.Report, "DNS 缓存刷新") {
		t.Fatalf("missing TUN or DNS flush status in report: %q", payload.Report)
	}
}
