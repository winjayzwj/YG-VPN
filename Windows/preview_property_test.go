//go:build !windows

package main

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ygvpn/windows/engine"
	"ygvpn/windows/profiles"
)

func TestPropertyPreviewMatchesFreshCompile(t *testing.T) {
	d, _, _ := fixture(t)
	d.lib.Entries = []entry{{ID: "local:1", Data: sampleProfile}, {ID: "local:2", Data: sampleProfile}}
	d.lib.Selected = "local:1"
	m := http.NewServeMux()
	d.previewRoutes(m)
	read := func() *httptest.ResponseRecorder {
		r := httptest.NewRecorder()
		m.ServeHTTP(r, httptest.NewRequest("GET", "/api/preview", nil))
		return r
	}
	rng := rand.New(rand.NewPCG(31, 715))
	for i := range 120 {
		prev := read()
		if prev.Code != 200 {
			t.Fatal(i, prev.Body)
		}
		selected := &d.lib.Entries[d.lib.index(d.lib.Selected)]
		switch i % 6 {
		case 0:
			d.lib.Selected = fmt.Sprint("local:", 1+rng.IntN(2))
		case 1:
			d.lib.Settings.Rules[0].Value = fmt.Sprintf("10.%d.0.0/16", rng.IntN(255))
		case 2:
			d.lib.Settings.AIAppsViaVPN = !d.lib.Settings.AIAppsViaVPN
		case 3:
			selected.Data = strings.ReplaceAll(sampleProfile, "LocalTest", fmt.Sprintf("Test%d", i))
		case 4:
			d.lastPreview.value.Selections["Route"] = "stale"
		case 5:
			original := selected.Data
			for _, invalid := range []string{"", "not a profile"} {
				selected.Data = invalid
				if missing := read(); missing.Code == 200 || d.lastPreview != nil {
					t.Fatal("invalid source hit cached result")
				}
			}
			selected.Data = original
		}
		got := read()
		d.lastPreview = nil
		want := read()
		if got.Code != 200 || !bytes.Equal(got.Body.Bytes(), want.Body.Bytes()) || strings.Contains(got.Body.String(), "12999") {
			t.Fatal("stale preview", i)
		}
	}
}

func TestPropertyRecoveryBudgetAndTakeover(t *testing.T) {
	rng := rand.New(rand.NewPCG(87, 610))
	now := time.Unix(1800000000, 0)
	var p reconnectPlan
	var starts []time.Time
	for i := range 4096 {
		now = now.Add(time.Duration(rng.IntN(120)) * time.Second)
		if p.reserve(now) {
			starts = append(starts, now)
		}
		if n := len(starts); n >= 4 && now.Sub(starts[n-4]) < 5*time.Minute {
			t.Fatal("four restarts inside five minutes", i)
		}
		l := library{Settings: profiles.DefaultOptions()}
		l.Settings.SystemProxyEnabled = i&1 != 0
		live := engine.Status{Running: i&2 != 0, SystemProxy: i&4 != 0}
		l.switchTUN(true, live)
		l.switchTUN(true, live)
		if l.Settings.SystemProxyEnabled || !l.Settings.TunEnabled {
			t.Fatal("dual takeover")
		}
		l.switchTUN(false, live)
		if l.Settings.SystemProxyEnabled != (i&1 != 0 && (!live.Running || live.SystemProxy)) {
			t.Fatal("reclaimed foreign proxy")
		}
	}
}
