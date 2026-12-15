package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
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
	"syscall"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	"ygvpn/windows/platform"
	"ygvpn/windows/profiles"
)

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
	want := []string{"GET:/connections", "PUT:/proxies/AI", "DELETE:/connections/c-ai"}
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
		return flushDNSCache() // mimic the real platform release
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

func TestRelaySSHArgsHostKeyAliasAndKeepAlive(t *testing.T) {
	tmp := t.TempDir()
	idFile := filepath.Join(tmp, "identity")
	khFile := filepath.Join(tmp, "known_hosts")

	base := relayConfig{
		Host:           "relay-us.example.net",
		User:           "wg_relay",
		Port:           2222,
		IdentityFile:   idFile,
		KnownHostsFile: khFile,
	}
	host, port, err := validateRelayConfig(base)
	if err != nil || host != "relay-us.example.net" || port != 2222 {
		t.Fatalf("validateRelayConfig(base) = (%q, %d, %v)", host, port, err)
	}
	joined := strings.Join(relaySSHArgs(base, host, port), " ")
	for _, want := range []string{
		"-o TCPKeepAlive=yes",
		"-o ServerAliveInterval=10",
		"-o ServerAliveCountMax=3",
		"-p 2222",
		"-l wg_relay",
		"-- relay-us.example.net",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("ssh args missing %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "HostKeyAlias=") {
		t.Fatalf("unexpected HostKeyAlias when omitted: %s", joined)
	}

	pinned := base
	pinned.Host = "198.51.100.10"
	pinned.HostKeyAlias = "relay-us.example.net"
	pHost, pPort, err := validateRelayConfig(pinned)
	if err != nil {
		t.Fatalf("validateRelayConfig(pinned) failed: %v", err)
	}
	pinnedJoined := strings.Join(relaySSHArgs(pinned, pHost, pPort), " ")
	for _, want := range []string{"-o HostKeyAlias=relay-us.example.net", "-- 198.51.100.10"} {
		if !strings.Contains(pinnedJoined, want) {
			t.Fatalf("pinned ssh args missing %q: %s", want, pinnedJoined)
		}
	}

	sameAlias := base
	sameAlias.HostKeyAlias = base.Host
	if strings.Contains(strings.Join(relaySSHArgs(sameAlias, host, port), " "), "HostKeyAlias=") {
		t.Fatalf("HostKeyAlias must be omitted when identical to Host")
	}

	for _, badAlias := range []string{"-oProxyCommand=id", "bad host", "relay.example\n"} {
		badCfg := pinned
		badCfg.HostKeyAlias = badAlias
		if _, _, err := validateRelayConfig(badCfg); err == nil {
			t.Fatalf("expected invalid HostKeyAlias %q to be rejected", badAlias)
		}
	}
}

type stubRelayReadEvent struct {
	data []byte
	from netip.AddrPort
	err  error
}

type stubRelayUDPConn struct {
	local      *net.UDPAddr
	reads      []stubRelayReadEvent
	readIdx    int
	writeErrs  []error
	writeIdx   int
	written    [][]byte
	writtenDst []netip.AddrPort
}

func (s *stubRelayUDPConn) LocalAddr() net.Addr { return s.local }

func (s *stubRelayUDPConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	if s.readIdx >= len(s.reads) {
		return 0, netip.AddrPort{}, net.ErrClosed
	}
	ev := s.reads[s.readIdx]
	s.readIdx++
	if ev.err != nil {
		return 0, netip.AddrPort{}, ev.err
	}
	n := copy(b, ev.data)
	return n, ev.from, nil
}

func (s *stubRelayUDPConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if s.writeIdx < len(s.writeErrs) {
		err := s.writeErrs[s.writeIdx]
		s.writeIdx++
		if err != nil {
			return 0, err
		}
	}
	s.written = append(s.written, append([]byte(nil), b...))
	s.writtenDst = append(s.writtenDst, addr)
	return len(b), nil
}

func TestRelayUploadDownloadUnmapAndTransientUDPErrors(t *testing.T) {
	// 1. relayUpload unmaps IPv4-in-IPv6 addresses and survives transient UDP errors.
	initPkt := make([]byte, 148)
	binary.LittleEndian.PutUint32(initPkt[:4], 1)
	initPkt[4] = 0x5a
	dataPkt := []byte("wg-after-transient")

	mappedPeer := netip.MustParseAddrPort("[::ffff:127.0.0.1]:54321")
	mappedLocal := &net.UDPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 41000}

	conn := &stubRelayUDPConn{
		local: mappedLocal,
		reads: []stubRelayReadEvent{
			{err: syscall.ENOBUFS},
			{err: syscall.EAGAIN},
			{err: syscall.EMSGSIZE},
			{err: syscall.Errno(10040)}, // WSAEMSGSIZE
			{data: initPkt, from: mappedPeer},
			{err: syscall.EMSGSIZE},
			{data: dataPkt, from: mappedPeer},
		},
	}
	var out bytes.Buffer
	var peer atomic.Pointer[relayPeer]
	relayUpload(conn, &out, &peer)

	gotPeer := peer.Load()
	if gotPeer == nil || gotPeer.addr != netip.MustParseAddrPort("127.0.0.1:54321") {
		t.Fatalf("expected unmapped peer 127.0.0.1:54321, got %+v", gotPeer)
	}
	var want bytes.Buffer
	for _, pkt := range [][]byte{initPkt, dataPkt} {
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
		want.Write(hdr[:])
		want.Write(pkt)
	}
	if !bytes.Equal(out.Bytes(), want.Bytes()) {
		t.Fatalf("relayUpload frames mismatch: got %d bytes, want %d bytes", out.Len(), want.Len())
	}

	// 2. relayDownload survives transient UDP write errors without killing the stream.
	var downIn bytes.Buffer
	for _, msg := range [][]byte{[]byte("drop-1"), []byte("drop-2"), []byte("drop-3"), []byte("drop-4"), []byte("deliver-ok")} {
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(msg)))
		downIn.Write(hdr[:])
		downIn.Write(msg)
	}
	downConn := &stubRelayUDPConn{
		local: mappedLocal,
		writeErrs: []error{
			syscall.ENOBUFS,
			syscall.EAGAIN,
			syscall.EMSGSIZE,
			syscall.Errno(10040), // WSAEMSGSIZE
			nil,
		},
	}
	var downPeer atomic.Pointer[relayPeer]
	downPeer.Store(&relayPeer{addr: mappedPeer})
	relayDownload(&downIn, downConn, &downPeer)
	if len(downConn.written) != 1 || string(downConn.written[0]) != "deliver-ok" {
		t.Fatalf("relayDownload written = %q, want [deliver-ok]", downConn.written)
	}
	if downConn.writtenDst[0] != netip.MustParseAddrPort("127.0.0.1:54321") {
		t.Fatalf("relayDownload dst = %v, want unmapped 127.0.0.1:54321", downConn.writtenDst[0])
	}

	// Non-transient error still returns false from isRelayTransientUDPError.
	if isRelayTransientUDPError(syscall.EINVAL) || isRelayTransientUDPError(errors.New("fatal")) {
		t.Fatal("non-transient error misclassified as transient")
	}
}

func TestRelaySSHBackoffReconnectAndRedial(t *testing.T) {
	origBin := relayResolveSSHBinary
	origLaunch := relayLaunchSSH
	t.Cleanup(func() {
		relayResolveSSHBinary = origBin
		relayLaunchSSH = origLaunch
	})
	relayResolveSSHBinary = func() (string, error) { return "mock-ssh", nil }

	tmp := t.TempDir()
	cfg := relayConfig{
		Host:           "198.51.100.20",
		HostKeyAlias:   "relay.example.net",
		User:           "wg",
		Port:           22,
		IdentityFile:   filepath.Join(tmp, "identity"),
		KnownHostsFile: filepath.Join(tmp, "known_hosts"),
	}

	type mockProc struct {
		attempt int
		kill    func()
	}

	installMockSSH := func(failAttempts map[int]bool) (*atomic.Int32, chan mockProc, *atomic.Pointer[[]string]) {
		var count atomic.Int32
		procs := make(chan mockProc, 16)
		var lastArgs atomic.Pointer[[]string]
		relayLaunchSSH = func(ssh string, args []string) ([3]*os.File, *child, error) {
			cp := slices.Clone(args)
			lastArgs.Store(&cp)
			n := int(count.Add(1))

			inR, inW, err := os.Pipe()
			if err != nil {
				return [3]*os.File{}, nil, err
			}
			outR, outW, err := os.Pipe()
			if err != nil {
				inR.Close()
				inW.Close()
				return [3]*os.File{}, nil, err
			}
			errR, errW, err := os.Pipe()
			if err != nil {
				inR.Close()
				inW.Close()
				outR.Close()
				outW.Close()
				return [3]*os.File{}, nil, err
			}

			done := make(chan struct{})
			var stopOnce sync.Once
			stop := func() {
				stopOnce.Do(func() {
					inR.Close()
					outW.Close()
					errW.Close()
				})
			}

			go func() {
				defer func() {
					stop()
					close(done)
				}()
				if failAttempts[n] {
					return
				}
				if _, err := io.WriteString(errW, relayReady); err != nil {
					return
				}
				prefix := []byte("R" + strconv.Itoa(n) + ":")
				var hdr [2]byte
				buf := make([]byte, relayMaxDatagram)
				for {
					if _, err := io.ReadFull(inR, hdr[:]); err != nil {
						return
					}
					sz := int(binary.BigEndian.Uint16(hdr[:]))
					if _, err := io.ReadFull(inR, buf[:sz]); err != nil {
						return
					}
					reply := append(append([]byte(nil), prefix...), buf[:sz]...)
					var outHdr [2]byte
					binary.BigEndian.PutUint16(outHdr[:], uint16(len(reply)))
					if _, err := outW.Write(append(outHdr[:], reply...)); err != nil {
						return
					}
				}
			}()

			procs <- mockProc{attempt: n, kill: stop}
			return [3]*os.File{inW, outR, errR}, &child{pid: uint32(1000 + n), done: done, stop: stop}, nil
		}
		return &count, procs, &lastArgs
	}

	makeInit := func(tag byte) []byte {
		pkt := make([]byte, 148)
		binary.LittleEndian.PutUint32(pkt[:4], 1)
		pkt[4] = tag
		return pkt
	}

	t.Run("auto_reconnect_with_backoff_preserving_loopback_port", func(t *testing.T) {
		count, procs, lastArgs := installMockSSH(map[int]bool{2: true, 3: true})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		h, err := setupRelayHandle(ctx, cfg, relayOptions{
			startupTimeout:       2 * time.Second,
			reconnectBaseBackoff: 20 * time.Millisecond,
			reconnectMaxBackoff:  80 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("setupRelayHandle failed: %v", err)
		}
		defer h.Stop()

		if args := lastArgs.Load(); args == nil || !strings.Contains(strings.Join(*args, " "), "-o HostKeyAlias=relay.example.net") {
			t.Fatalf("expected HostKeyAlias in launched SSH args: %v", args)
		}
		first := <-procs

		client, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(h.Endpoint())))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()

		initPkt := makeInit(0x11)
		if _, err := client.Write(initPkt); err != nil {
			t.Fatal(err)
		}
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		n, err := client.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], append([]byte("R1:"), initPkt...)) {
			t.Fatalf("unexpected R1 reply: n=%d err=%v", n, err)
		}

		// Simulate unexpected SSH drop; attempts 2 and 3 fail before attempt 4 succeeds.
		first.kill()

		select {
		case <-h.Done():
			t.Fatal("relay exited on unexpected SSH crash instead of reconnecting")
		default:
		}

		deadline := time.Now().Add(3 * time.Second)
		recovered := false
		for time.Now().Before(deadline) {
			_, _ = client.Write([]byte("after-crash"))
			_ = client.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
			n, err := client.Read(buf)
			if err == nil && string(buf[:n]) == "R4:after-crash" {
				recovered = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !recovered {
			t.Fatalf("SSH relay did not auto-reconnect through backoff to R4 (attempts=%d)", count.Load())
		}
		h.Stop()
		select {
		case <-h.Done():
		default:
			t.Fatal("relay still running after Stop()")
		}
	})

	t.Run("redial_restarts_ssh_immediately_preserving_loopback_port", func(t *testing.T) {
		_, _, _ = installMockSSH(nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		h, err := setupRelayHandle(ctx, cfg, relayOptions{
			startupTimeout:       2 * time.Second,
			reconnectBaseBackoff: 5 * time.Second,
			reconnectMaxBackoff:  8 * time.Second,
		})
		if err != nil {
			t.Fatalf("setupRelayHandle failed: %v", err)
		}
		defer h.Stop()

		client, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(h.Endpoint())))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()

		buf := make([]byte, 4096)
		initPkt := makeInit(0x22)
		if _, err := client.Write(initPkt); err != nil {
			t.Fatal(err)
		}
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := client.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], append([]byte("R1:"), initPkt...)) {
			t.Fatalf("unexpected R1 reply: n=%d err=%v", n, err)
		}

		// Proactively trigger Redial(); must restart SSH promptly without waiting 5s backoff.
		start := time.Now()
		h.Redial()
		deadline := start.Add(2 * time.Second)
		gotR2 := false
		for time.Now().Before(deadline) {
			_, _ = client.Write([]byte("after-redial"))
			_ = client.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
			n, err := client.Read(buf)
			if err == nil && string(buf[:n]) == "R2:after-redial" {
				gotR2 = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !gotR2 {
			t.Fatal("Redial() did not restart SSH to R2 on the same loopback UDP port")
		}
	})
}

func TestPinSSHRelayForTUN(t *testing.T) {
	origLookup := lookupRelayIPAddrs
	t.Cleanup(func() { lookupRelayIPAddrs = origLookup })

	base := relayConfig{Host: "relay-hk.example.net", User: "wg", Port: 22}

	// 1. Mixed IPv6 + IPv4 resolution pins IPv4, sets HostKeyAlias, and excludes only the address dialled.
	lookupRelayIPAddrs = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if host != "relay-hk.example.net" {
			t.Fatalf("unexpected lookup host %q", host)
		}
		return []net.IPAddr{
			{IP: net.ParseIP("2001:db8::5")},
			{IP: net.ParseIP("198.51.100.7")},
			{IP: net.ParseIP("198.51.100.7")},
		}, nil
	}
	pinned, excludes, err := pinSSHRelayForTUN(context.Background(), base)
	if err != nil {
		t.Fatalf("pinSSHRelayForTUN failed: %v", err)
	}
	if pinned.Host != "198.51.100.7" || pinned.HostKeyAlias != "relay-hk.example.net" {
		t.Fatalf("unexpected pinned relay config: %+v", pinned)
	}
	if !slices.Equal(excludes, []string{"198.51.100.7"}) {
		t.Fatalf("unexpected excludes: %v", excludes)
	}

	// 2. DNS failure or empty result must reject TUN startup to prevent routing loop.
	lookupRelayIPAddrs = func(context.Context, string) ([]net.IPAddr, error) {
		return nil, errors.New("dns failure")
	}
	if _, _, err := pinSSHRelayForTUN(context.Background(), base); err == nil {
		t.Fatal("expected TUN startup rejection when SSH relay DNS lookup fails")
	}
	lookupRelayIPAddrs = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{}, nil
	}
	if _, _, err := pinSSHRelayForTUN(context.Background(), base); err == nil {
		t.Fatal("expected TUN startup rejection when SSH relay DNS returns empty list")
	}

	// 3. Literal IP host skips DNS lookup and leaves HostKeyAlias empty.
	lookupRelayIPAddrs = func(context.Context, string) ([]net.IPAddr, error) {
		t.Fatal("literal IP must not invoke DNS lookup")
		return nil, nil
	}
	ipCfg := relayConfig{Host: "203.0.113.9", User: "wg", Port: 22}
	pinnedIP, ipExcludes, err := pinSSHRelayForTUN(context.Background(), ipCfg)
	if err != nil || pinnedIP.Host != "203.0.113.9" || pinnedIP.HostKeyAlias != "" || !slices.Equal(ipExcludes, []string{"203.0.113.9"}) {
		t.Fatalf("unexpected IP literal pin result: %+v %v %v", pinnedIP, ipExcludes, err)
	}
}
