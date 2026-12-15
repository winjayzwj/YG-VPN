package platform

import (
	"encoding/json"
	"errors"
	"net"
	"testing"
)

type fakeProxy struct {
	live     proxyState
	saved    *proxyReceipt
	failSet  bool
	takeover *proxyState
}

func (f *fakeProxy) snapshot() (proxyState, error) { return f.live, nil }
func (f *fakeProxy) set(w proxyWrite) error {
	if f.failSet {
		f.failSet = false
		return errors.New("write failed")
	}
	f.live = w.to
	return nil
}
func (f *fakeProxy) receipt() (*proxyReceipt, error) { return f.saved, nil }
func (f *fakeProxy) save(r *proxyReceipt) error {
	f.saved = r
	if r != nil && f.takeover != nil {
		f.live = *f.takeover
	}
	return nil
}
func (f *fakeProxy) refresh() error { return nil }

func TestRestoreAfterCrashOrTakeover(t *testing.T) {
	origProbe := loopbackPortAlive
	t.Cleanup(func() { loopbackPortAlive = origProbe })
	loopbackPortAlive = func(host string, port int) bool { return false }
	old := proxyState{Flags: 13, Server: "prior.example:8080"}
	applied := proxyState{Flags: 3, Server: "127.0.0.1:7890"}
	external := proxyState{Flags: 3, Server: "127.0.0.1:9999"}
	for _, tc := range []struct {
		name       string
		live, want proxyState
	}{
		{"crash before native write", old, old}, {"crash after native write", applied, old},
		{"another manager changed server", external, external},
		{"user disabled endpoint", proxyState{1, applied.Server}, proxyState{1, applied.Server}},
		{"user enabled auto-detection while connected", proxyState{11, applied.Server}, proxyState{9, ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &fakeProxy{live: tc.live, saved: &proxyReceipt{Before: old, Applied: applied}}
			for i := 0; i < 2; i++ {
				if e := changeProxy(s, ""); e != nil {
					t.Fatal(e)
				}
			}
			if s.live != tc.want || s.saved != nil {
				t.Fatalf("restore = %+v, receipt=%+v", s.live, s.saved)
			}
		})
	}
}
func TestProxySwitchAndFailedApply(t *testing.T) {
	old := proxyState{Flags: 11, Server: "previous:91"}
	s := &fakeProxy{live: old}
	for _, endpoint := range []string{"127.0.0.1:81", "127.0.0.1:82", "127.0.0.1:82", ""} {
		if e := changeProxy(s, endpoint); e != nil {
			t.Fatal(e)
		}
	}
	if s.live != old || s.saved != nil {
		t.Fatal("lost baseline across port change")
	}
	s.failSet = true
	if e := changeProxy(s, "127.0.0.1:83"); e == nil || s.live != old || s.saved != nil {
		t.Fatal("failed takeover was not rolled back")
	}
}
func TestWindowURLBoundary(t *testing.T) {
	for _, s := range []string{"http://127.0.0.1:19321/launch?token=x", "http://[::1]:8080/#token"} {
		if !validWindowURL(s) {
			t.Errorf("rejected %s", s)
		}
	}
	for _, s := range []string{"file:///C:/app.exe", "http://foo:80", "http://127.0.0.1:80@elsewhere:80", "http://127.0.0.1:0/", "http://127.0.0.1:90/\\remote", "http://127.0.0.1:90/\"x"} {
		if validWindowURL(s) {
			t.Errorf("accepted %s", s)
		}
	}
}
func TestTUNPrivilegeBoundary(t *testing.T) {
	req := tunRequest{Port: 7891, DNSPort: 9901, Exclude: []string{"2001:db8::42", "192.0.2.9"}}
	b, e := req.config()
	if e != nil {
		t.Fatal(e)
	}
	var cfg struct {
		Proxies []struct {
			Server, Type string
			Port         int
		}
		TUN struct {
			Exclude []string `json:"route-exclude-address"`
		}
	}
	if e = json.Unmarshal(b, &cfg); e != nil {
		t.Fatal(e)
	}
	if len(cfg.Proxies) != 1 || cfg.Proxies[0].Server != "127.0.0.1" || cfg.Proxies[0].Type != "socks5" || cfg.Proxies[0].Port != 7891 {
		t.Fatal("unexpected elevated outbound")
	}
	if got := cfg.TUN.Exclude; len(got) != 2 || got[0] != "2001:db8::42/128" || got[1] != "192.0.2.9/32" {
		t.Fatal(got)
	}
	for _, s := range []string{"0.0.0.0/0", "C:\\tmp\\provider", "file:config.yaml", "fe80::1%2", "::"} {
		req.Exclude = []string{s}
		if _, e = req.config(); e == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}

func TestExternalTakeoverDuringProxyJournalFlush(t *testing.T) {
	external := proxyState{3, "elsewhere:8080"}
	s := &fakeProxy{live: proxyState{1, ""}, takeover: &external}
	if e := changeProxy(s, "127.0.0.1:8900"); e == nil || s.live != external || s.saved != nil {
		t.Fatal("overwrote a concurrent proxy change")
	}
}

func TestExternalTakeoverDuringRestoreProbe(t *testing.T) {
	applied := proxyState{3, "127.0.0.1:7890"}
	external := proxyState{3, "proxy.example:8080"}
	s := &fakeProxy{live: applied, saved: &proxyReceipt{Before: proxyState{3, "localhost:7891"}, Applied: applied}}
	origProbe := loopbackPortAlive
	t.Cleanup(func() { loopbackPortAlive = origProbe })
	loopbackPortAlive = func(host string, port int) bool {
		s.live = external
		return false
	}
	if err := changeProxy(s, ""); err != nil || s.live != external || s.saved != nil {
		t.Fatalf("restore after takeover = %+v, receipt=%+v, err=%v", s.live, s.saved, err)
	}
}

func TestUnrestorableLoopbackNeverOverwritten(t *testing.T) {
	origProbe := loopbackPortAlive
	origFlush := flushDNSCacheImpl
	t.Cleanup(func() {
		loopbackPortAlive = origProbe
		flushDNSCacheImpl = origFlush
	})
	loopbackPortAlive = func(host string, port int) bool { return false }
	flushed := 0
	flushDNSCacheImpl = func() error { flushed++; return nil }

	cases := []struct {
		name      string
		initial   proxyState
		wantClean proxyState
	}{
		{"ipv4 loopback dead", proxyState{Flags: 3, Server: "127.0.0.1:7897"}, proxyState{Flags: 1, Server: ""}},
		{"manual proxy only", proxyState{Flags: 2, Server: "127.0.0.1:7897"}, proxyState{Flags: 1, Server: ""}},
		{"localhost dead", proxyState{Flags: 11, Server: "localhost:7897"}, proxyState{Flags: 9, Server: ""}},
		{"ipv6 loopback dead", proxyState{Flags: 3, Server: "[::1]:7897"}, proxyState{Flags: 1, Server: ""}},
		{"per-protocol dead loopback", proxyState{Flags: 3, Server: "http=127.0.0.1:7897;https=127.0.0.1:7897;socks=127.0.0.1:7898"}, proxyState{Flags: 1, Server: ""}},
		{"scheme-prefixed dead loopback", proxyState{Flags: 3, Server: "http://127.0.0.1:7897"}, proxyState{Flags: 1, Server: ""}},
		{"disabled loopback preserved", proxyState{Flags: 1, Server: "127.0.0.1:7897"}, proxyState{Flags: 1, Server: "127.0.0.1:7897"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flushed = 0
			s := &fakeProxy{live: tc.initial}
			if got := sanitizeDeadLoopbackProxy(tc.initial); got != tc.wantClean {
				t.Fatal("legacy receipt cleanup", got)
			}
			err := changeProxy(s, "127.0.0.1:7890")
			if tc.initial != tc.wantClean {
				if !errors.Is(err, ErrProxyYielded) || s.live != tc.initial || s.saved != nil || flushed != 0 {
					t.Fatalf("changed unavailable proxy: %+v", s)
				}
				return
			}
			if err != nil {
				t.Fatalf("apply failed: %v", err)
			}
			if s.saved == nil || s.saved.Before != tc.wantClean {
				t.Fatalf("saved Before = %+v, want %+v", s.saved, tc.wantClean)
			}
			if err := changeProxy(s, ""); err != nil {
				t.Fatalf("restore failed: %v", err)
			}
			if s.live != tc.wantClean || s.saved != nil {
				t.Fatalf("restored = %+v receipt=%+v, want %+v", s.live, s.saved, tc.wantClean)
			}
			if flushed != 1 {
				t.Fatalf("expected 1 DNS flush on restore, got %d", flushed)
			}
		})
	}
}

func TestRestoreLiveVsDeadLoopbackProxyAndDNSFlush(t *testing.T) {
	origProbe := loopbackPortAlive
	origFlush := flushDNSCacheImpl
	t.Cleanup(func() {
		loopbackPortAlive = origProbe
		flushDNSCacheImpl = origFlush
	})
	alive := true
	probeCalls := 0
	loopbackPortAlive = func(host string, port int) bool {
		probeCalls++
		return alive && port == 7897
	}
	flushed := 0
	flushDNSCacheImpl = func() error { flushed++; return nil }

	clash := proxyState{Flags: 3, Server: "127.0.0.1:7897"}

	t.Run("live loopback restored cleanly", func(t *testing.T) {
		alive = true
		flushed = 0
		s := &fakeProxy{live: clash}
		if err := changeProxy(s, "127.0.0.1:7890"); err != nil {
			t.Fatal(err)
		}
		if s.saved == nil || s.saved.Before != clash {
			t.Fatalf("expected live Clash baseline preserved, got %+v", s.saved)
		}
		if err := changeProxy(s, ""); err != nil {
			t.Fatal(err)
		}
		if s.live != clash || s.saved != nil {
			t.Fatalf("expected live Clash restored, got %+v receipt=%+v", s.live, s.saved)
		}
		if flushed != 1 {
			t.Fatalf("expected DNS flush on restore, got %d", flushed)
		}
	})

	t.Run("loopback died while running forces proxy off", func(t *testing.T) {
		alive = true
		flushed = 0
		s := &fakeProxy{live: clash}
		if err := changeProxy(s, "127.0.0.1:7890"); err != nil {
			t.Fatal(err)
		}
		// Simulate Clash exiting while our VPN was active.
		alive = false
		if err := changeProxy(s, ""); err != nil {
			t.Fatal(err)
		}
		want := proxyState{Flags: 1, Server: ""}
		if s.live != want || s.saved != nil {
			t.Fatalf("dead loopback was not cleared: live=%+v receipt=%+v", s.live, s.saved)
		}
		if flushed != 1 {
			t.Fatalf("expected DNS flush on restore, got %d", flushed)
		}
	})

	t.Run("non-loopback proxy never probed", func(t *testing.T) {
		probeCalls = 0
		flushed = 0
		corp := proxyState{Flags: 11, Server: "proxy.corp.example:8080"}
		s := &fakeProxy{live: corp}
		if err := changeProxy(s, "127.0.0.1:7890"); err != nil {
			t.Fatal(err)
		}
		if err := changeProxy(s, ""); err != nil {
			t.Fatal(err)
		}
		if probeCalls != 0 || s.live != corp || flushed != 1 {
			t.Fatalf("probeCalls=%d live=%+v flushed=%d", probeCalls, s.live, flushed)
		}
	})
}

func TestCrashRestoreWhileSessionPortsAreStillListening(t *testing.T) {
	origProbe := loopbackPortAlive
	t.Cleanup(func() { loopbackPortAlive = origProbe })
	// The desktop owns IPv4 on these ports. A separate IPv6 proxy uses port 7891.
	loopbackPortAlive = func(host string, port int) bool {
		return host == "127.0.0.1" || host == "localhost" || (host == "::1" && port == 7891)
	}
	want := proxyState{Flags: 3, Server: "socks=localhost:7891;https=corp.example:8080"}
	s := &fakeProxy{live: proxyState{Flags: 3, Server: "http=127.0.0.1:7890;socks=localhost:7891;https=corp.example:8080"}}
	original := s.live
	if err := changeProxy(s, "127.0.0.1:7892", 7890, 7891, 7892); !errors.Is(err, ErrProxyYielded) || s.saved != nil || s.live != original {
		t.Fatal("accepted a lossy manual proxy snapshot", err)
	}
	// Receipts from earlier versions must still be recoverable after a crash.
	if got := sanitizeDeadLoopbackProxy(original, 7890, 7891, 7892); got != want {
		t.Fatal(got)
	}
	s.live = proxyState{3, "127.0.0.1:7892"}
	s.saved = &proxyReceipt{Before: want, Applied: s.live}
	if err := changeProxy(s, ""); err != nil || s.live != want || s.saved != nil {
		t.Fatalf("watchdog restore = %+v, receipt=%+v, err=%v", s.live, s.saved, err)
	}
}

func TestDefaultLoopbackPortAliveRealSocket(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if !defaultLoopbackPortAlive("127.0.0.1", port) {
		ln.Close()
		t.Fatalf("expected listening port %d to be alive", port)
	}
	if !defaultLoopbackPortAlive("localhost", port) {
		ln.Close()
		t.Fatalf("expected localhost:%d to be alive", port)
	}
	ln.Close()
	if defaultLoopbackPortAlive("127.0.0.1", port) {
		t.Fatalf("expected closed port %d to be dead", port)
	}
}
