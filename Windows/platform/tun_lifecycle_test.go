package platform

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

func TestTUNDNSAndRoutesFollowSession(t *testing.T) {
	for _, tc := range []struct {
		port      int
		exclude   []string
		wantRoute []string
		wantDNS   string
	}{
		{12002, []string{"::ffff:192.0.2.9"}, []string{"192.0.2.9/32"}, "udp://127.0.0.1:12002"},
		{13002, nil, nil, "udp://127.0.0.1:13002"},
	} {
		req := tunRequest{Port: 12001, DNSPort: tc.port, Exclude: tc.exclude}
		data, err := req.config()
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Tun struct {
				Enable    bool
				AutoRoute bool     `json:"auto-route"`
				Exclude   []string `json:"route-exclude-address"`
				Hijack    []string `json:"dns-hijack"`
			}
			DNS struct {
				Enable     bool
				Mode       string `json:"enhanced-mode"`
				Cache      string `json:"cache-algorithm"`
				Nameserver []string
				Bootstrap  []string `json:"default-nameserver"`
			}
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatal(err)
		}
		if !cfg.Tun.Enable || !cfg.Tun.AutoRoute || !slices.Equal(cfg.Tun.Exclude, tc.wantRoute) {
			t.Fatalf("session %d routes: %+v", tc.port, cfg.Tun)
		}
		if !slices.Contains(cfg.Tun.Hijack, "any:53") || !slices.Contains(cfg.Tun.Hijack, "tcp://any:53") {
			t.Fatalf("session %d DNS capture: %v", tc.port, cfg.Tun.Hijack)
		}
		want := []string{tc.wantDNS}
		if !cfg.DNS.Enable || cfg.DNS.Mode != "normal" || cfg.DNS.Cache != "yg-forward" || !slices.Equal(cfg.DNS.Nameserver, want) || !slices.Equal(cfg.DNS.Bootstrap, want) {
			t.Fatalf("session %d DNS: %+v", tc.port, cfg.DNS)
		}
	}
}

func TestTUNDNSPortCannotServeSOCKS(t *testing.T) {
	req := tunRequest{Port: 12001, DNSPort: 12002, Policy: TUNPolicy{
		Predicates: []TUNPredicate{{Kind: "PROCESS-NAME", Value: "Editor.exe"}},
		Ports:      []int{12003},
	}}
	if _, err := req.config(); err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{12001, 12003} {
		req.DNSPort = port
		if _, err := req.config(); err == nil {
			t.Errorf("accepted DNS on SOCKS port %d", port)
		}
	}
}

func TestTUNDNSFlushReportsRecovery(t *testing.T) {
	original, before := flushDNSCacheImpl, LastDNSFlush()
	t.Cleanup(func() {
		flushDNSCacheImpl = original
		dnsFlushMu.Lock()
		dnsFlushStatus = before
		dnsFlushMu.Unlock()
	})
	failure := errors.New("offline flush failure")
	flushDNSCacheImpl = func() error { return failure }
	if err := FlushDNSCache(); !errors.Is(err, failure) {
		t.Fatalf("flush error = %v", err)
	}
	if got := LastDNSFlush(); got.Count != before.Count+1 || got.LastError != failure.Error() {
		t.Fatalf("failed flush: %+v", got)
	}
	flushDNSCacheImpl = func() error { return nil }
	if err := FlushDNSCache(); err != nil {
		t.Fatal(err)
	}
	if got := LastDNSFlush(); got.Count != before.Count+2 || got.LastError != "" {
		t.Fatalf("recovered flush: %+v", got)
	}
}

func TestTUNRouteSampleAndMappedExclusions(t *testing.T) {
	r := tunRequest{Port: 12001, DNSPort: 12002, Exclude: []string{"198.18.10.1", "::ffff:198.18.10.2"}}
	if got := r.routeSamples()[0].As4(); got != ([4]byte{198, 18, 10, 3}) {
		t.Fatal(got)
	}
	for _, s := range []string{"::ffff:0.0.0.0", "::ffff:224.0.0.1"} {
		r.Exclude = []string{s}
		if _, e := r.config(); e == nil {
			t.Fatal("unsafe exclusion", s)
		}
	}
}
