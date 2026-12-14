//go:build !windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"ygvpn/windows/engine"
	"ygvpn/windows/profiles"
)

// Use the actual pipe handler, but only the in-memory persistence and disconnected host.
func settingsFixture(t *testing.T) (*desktop, func(string) error) {
	t.Helper()
	d, server, token := fixture(t)
	bridge := nativeBridge{launchInfo{server.Listener.Addr().String(), token}, server.Config.Handler, d}
	return d, func(patch string) error {
		result, err := bridge.handle(context.Background(), nativeRequest{Action: "settings", Body: json.RawMessage(patch)})
		if err != nil {
			return err
		}
		var reply struct{ Error string }
		if err = json.Unmarshal(result, &reply); err != nil {
			return err
		}
		if reply.Error != "" {
			return errors.New(reply.Error)
		}
		return nil
	}
}

func TestTakeoverRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name               string
		mixed, http, socks int
		system             bool
	}{
		{"boundary", 1, 0, 0, true}, {"local", 7897, 0, 0, false}, {"http", 0, 8083, 0, false}, {"socks", 0, 0, 7897, false}, {"system", 7897, 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, set := settingsFixture(t)
			initial := profiles.DefaultOptions()
			initial.MixedPort, initial.HTTPPort, initial.SocksPort, initial.SystemProxyEnabled = tc.mixed, tc.http, tc.socks, tc.system
			d.lib.Settings = initial
			for _, patch := range []string{`{"tunEnabled":true}`, `{"tunEnabled":true}`} {
				if err := set(patch); err != nil {
					t.Fatal(err)
				}
				if !d.lib.Settings.TunEnabled || d.lib.Settings.SystemProxyEnabled {
					t.Fatal("TUN may not claim WinINet")
				}
			}
			// Round trip through the on-disk schema. Consent must never be serialized.
			b, err := json.Marshal(d.lib)
			if err != nil {
				t.Fatal(err)
			}
			d.lib = library{}
			if err = json.Unmarshal(b, &d.lib); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err = set(`{"tunEnabled":false}`); err != nil {
					t.Fatal(err)
				}
			}
			if !reflect.DeepEqual(d.lib.Settings, initial) {
				t.Fatalf("lost original %s settings", tc.name)
			}
		})
	}
}
func TestTakeoverLegacyAndFailure(t *testing.T) {
	d, set := settingsFixture(t)
	d.lib.Settings = profiles.Options{Mode: "rule", RuleSource: "builtin", Fallback: "proxy", TunEnabled: true, SocksPort: 7897}
	if err := set(`{"tunEnabled":false}`); err != nil {
		t.Fatal(err)
	}
	if v := d.lib.Settings; v.SystemProxyEnabled || !v.ProxyEnabled || v.SocksPort != 7897 || v.MixedPort != 0 {
		t.Fatal("legacy TUN should fall back to local SOCKS")
	}
	if err := set(`{"systemProxyEnabled":true}`); err != nil {
		t.Fatal(err)
	}
	if v := d.lib.Settings; !v.SystemProxyEnabled || v.MixedPort != 7898 || v.TunEnabled {
		t.Fatal("explicit system proxy needs HTTP support")
	}
	if err := set(`{"tunEnabled":true,"systemProxyEnabled":true}`); err == nil {
		t.Fatal("ambiguous implicit double takeover")
	}
	if err := set(`{"tunEnabled":true}`); err != nil {
		t.Fatal(err)
	}
	save := d.persist
	d.persist = func(string, library) error { return errors.New("injected persistence failure") }
	if err := set(`{"tunEnabled":false}`); err == nil || !d.lib.Settings.TunEnabled {
		t.Fatal("failed transition committed")
	}
	d.persist = save
	if err := set(`{"tunEnabled":false}`); err != nil || !d.lib.Settings.SystemProxyEnabled {
		t.Fatal("retry lost previous system choice")
	}
}
func TestTakeoverHonoursAdvancedPortEdits(t *testing.T) {
	d, set := settingsFixture(t)
	for _, patch := range []string{`{"systemProxyEnabled":true}`, `{"tunEnabled":true}`, `{"mixedPort":0,"socksPort":1080}`, `{"tunEnabled":false}`} {
		if err := set(patch); err != nil {
			t.Fatal(err)
		}
	}
	if v := d.lib.Settings; v.SystemProxyEnabled || v.MixedPort != 0 || v.SocksPort != 1080 {
		t.Fatal("stale system preference overrode explicit port edit")
	}
	if err := set(`{"mixedPort":-1}`); err == nil {
		t.Fatal("invalid port accepted")
	}
}

func TestTakeoverReturnRequiresActualOwnership(t *testing.T) {
	for _, owned := range []bool{false, true} {
		l := library{Settings: profiles.DefaultOptions()}
		l.Settings.SystemProxyEnabled = true
		l.switchTUN(true, engine.Status{Running: true, SystemProxy: owned})
		l.switchTUN(false, engine.Status{})
		if l.Settings.SystemProxyEnabled != owned || l.ReturnToSystemProxy {
			t.Errorf("original live=%v, got %+v", owned, l.Settings)
		}
	}
}
func TestTakeoverManualOverrideAndEmptyPorts(t *testing.T) {
	d, set := settingsFixture(t)
	if err := set(`{"unknown":true}`); err == nil {
		t.Fatal("accepted unknown patch")
	}
	if err := set(`{"tunEnabled":true,"proxyEnabled":false,"mixedPort":0}`); err != nil {
		t.Fatal(err)
	}
	if err := set(`{"tunEnabled":false}`); err != nil {
		t.Fatal(err)
	}
	if s := d.lib.Settings; !s.ProxyEnabled || s.MixedPort != 7897 || s.SystemProxyEnabled {
		t.Fatal("local port not restored")
	}
	for _, p := range []string{`{"systemProxyEnabled":true}`, `{"tunEnabled":true}`, `{"systemProxyEnabled":false}`, `{"tunEnabled":false}`} {
		if err := set(p); err != nil {
			t.Fatal(err)
		}
	}
	if d.lib.Settings.SystemProxyEnabled || d.lib.ReturnToSystemProxy {
		t.Fatal("explicit opt-out discarded")
	}
	for _, port := range []int{1, 7896, 7897, 65535} {
		l := library{Settings: profiles.DefaultOptions()}
		l.Settings.HTTPPort = port
		l.Settings.MixedPort = 0
		l.switchSystem(true)
		if l.Settings.MixedPort != 0 || l.Settings.HTTPPort != port {
			t.Fatal("changed existing HTTP port")
		}
		l.Settings.HTTPPort = 0
		l.Settings.SocksPort = port
		l.switchSystem(true)
		want := 7897
		if port == 7897 {
			want++
		}
		if l.Settings.MixedPort != want || l.Settings.SocksPort != port {
			t.Fatal("unexpected fallback")
		}
	}
}

func TestTakeoverClosingRejectsQueuedSettings(t *testing.T) {
	d, set := settingsFixture(t)
	d.closing.Store(true)
	if err := set(`{"systemProxyEnabled":true}`); err == nil || d.lib.Settings.SystemProxyEnabled {
		t.Fatal("shutdown allowed a late takeover")
	}
}
