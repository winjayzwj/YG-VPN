//go:build !windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
	"ygvpn/windows/profiles"
)

func TestNativeSessionBoundaries(t *testing.T) {
	d, server, token := fixture(t)
	b := nativeBridge{launchInfo{server.Listener.Addr().String(), token}, server.Config.Handler, d}
	raw, _ := json.Marshal(sourceInput{Name: "Offline", Content: sampleProfile})
	var stream bytes.Buffer
	for _, line := range []string{
		`{"action":"source/import","body":` + string(raw) + "}",
		`{"action":"preferences","body":{"appearance":"dark","trayLatency":true}}`,
		`{"action":"state"}`, `{"action":"pulse"}`,
		`{"action":"source/export","body":{}}`, `{"action":"file","body":{"path":"../private.yaml"}}`,
		`{"action":"preferences","body":{"appearance":"bad"}}`,
		`{"action":"settings","body":{"mixedPort":-1}}`,
		`{"action":"settings","body":{"mode":"direct"}}`, `{"action":"state"}`,
	} {
		fmt.Fprintln(&stream, line)
	}
	var out bytes.Buffer
	if err := b.serve(context.Background(), &stream, &out); err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{token, "12999", "LocalTest", "private.yaml"} {
		if strings.Contains(out.String(), private) {
			t.Fatal("native IPC disclosed private data")
		}
	}
	lines := bufio.NewScanner(&out)
	n := 0
	for lines.Scan() {
		n++
		var v map[string]any
		if err := json.Unmarshal(lines.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		if (v["error"] != nil) != (n >= 5 && n <= 8) {
			t.Fatalf("unexpected operation result %d", n)
		}
		if n == 3 && (v["appearance"] != "dark" || v["selected"] == "" || v["trayLatency"] != true) {
			t.Fatal("missing selection or preferences")
		}
		if n == 4 && (v["sources"] != nil || v["settings"] != nil || v["traffic"] == nil) {
			t.Fatal("pulse exposed the full state")
		}
	}
	if n != 10 || d.lib.Appearance != "dark" || d.lib.Settings.Mode != "direct" || d.lib.Settings.MixedPort != 7897 || len(d.lib.Settings.Rules) == 0 {
		t.Fatal("partial settings lost or reordered")
	}
	for _, input := range []string{"{", strings.Repeat("a", 256<<10)} {
		if b.serve(context.Background(), strings.NewReader(input), io.Discard) == nil {
			t.Fatal("accepted invalid IPC frame")
		}
	}
}
func BenchmarkWindowRefresh(b *testing.B) {
	// Compare identical Go-side serialization paths without either OS registry or network I/O.
	for _, n := range []int{1, 256} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			d, err := newDesktop(b.TempDir(), "unused", func() {})
			if err != nil {
				b.Fatal(err)
			}
			for i := 0; i < n; i++ {
				d.lib.Entries = append(d.lib.Entries, entry{ID: fmt.Sprintf("local:%d", i), Name: "Offline", Kind: "yaml"})
			}
			for i := 0; i < 200; i++ {
				d.lib.Settings.Rules = append(d.lib.Settings.Rules, profiles.Rule{Kind: "suffix", Value: "fixture.invalid", Action: "direct"})
			}
			mux := http.NewServeMux()
			d.register(mux)
			req := httptest.NewRequest("GET", "http://127.0.0.1/api/state", nil)
			for _, mode := range []string{"web-state", "native-state", "native-pulse"} {
				b.Run(mode, func(b *testing.B) {
					b.ReportAllocs()
					var size int
					for b.Loop() {
						if mode == "web-state" {
							w := httptest.NewRecorder()
							mux.ServeHTTP(w, req)
							size = w.Body.Len()
						} else {
							v, err := d.nativeState(mode == "native-state")
							if err != nil {
								b.Fatal(err)
							}
							size = len(v)
						}
					}
					b.ReportMetric(float64(size), "bytes/frame")
				})
			}
		})
	}
}

func TestNativeRustPipe(t *testing.T) {
	ui := os.Getenv("YG_VERIFY_UI")
	if ui == "" {
		t.Skip("set YG_VERIFY_UI to a host preview build")
	}
	d, server, token := fixture(t)
	b := nativeBridge{launchInfo{server.Listener.Addr().String(), token}, server.Config.Handler, d}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ui, "--pipe-test")
	send, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	receive, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	err = b.serve(ctx, receive, send)
	send.Close()
	if wait := cmd.Wait(); err != nil || wait != nil {
		t.Fatalf("rust pipe: %v / %v", err, wait)
	}
	if len(d.lib.Entries) != 1 || !d.lib.TrayLatency || d.engine.Status().Running {
		t.Fatal("unexpected IPC state")
	}
}

func TestPropertyProbeYieldsToDisconnect(t *testing.T) {
	// All nonempty command streams up to six requests, including a probe at EOF.
	for code := 2; code < 128; code++ {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		var input, output bytes.Buffer
		var want, got []string
		for bits := code; bits > 1; bits >>= 1 {
			action := []string{"disconnect", "source/probe"}[bits&1]
			fmt.Fprintf(&input, "{\"action\":%q,\"body\":{}}\n", action)
			want = append(want, "/api/"+action)
		}
		bridge := nativeBridge{session: launchInfo{Host: "127.0.0.1:1"}, handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/source/probe" {
				<-r.Context().Done()
			}
			got = append(got, r.URL.Path)
			reply(w, nil, r.Context().Err())
		})}
		err := bridge.serve(ctx, &input, &output)
		stopped := ctx.Err()
		cancel()
		lines := strings.Split(strings.TrimSpace(output.String()), "\n")
		if err != nil || stopped != nil || !slices.Equal(got, want) || len(lines) != len(want) {
			t.Fatalf("stream %b: %v %v %v", code, err, stopped, got)
		}
		for i, path := range want {
			field := `"ok"`
			if path == "/api/source/probe" {
				field = `"error"`
			}
			if !strings.Contains(lines[i], field) {
				t.Fatalf("reply %d out of order for %b", i, code)
			}
		}
	}
}

func TestNativePulseMatchesFullState(t *testing.T) {
	d, _, _ := fixture(t)
	d.wantConnection = true
	d.lib.Selected = "local:bench"
	snapshot := func(full bool) map[string]json.RawMessage {
		raw, err := d.nativeState(full)
		if err != nil {
			t.Fatal(err)
		}
		var state map[string]json.RawMessage
		if err = json.Unmarshal(raw, &state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	pulse, full := snapshot(false), snapshot(true)
	for _, name := range []string{"elapsed", "traffic", "wanted", "selected"} {
		if len(pulse[name]) == 0 || !bytes.Equal(pulse[name], full[name]) {
			t.Fatalf("mismatch in %s", name)
		}
	}
	if allocations := testing.AllocsPerRun(100, func() { _, _ = d.nativeState(false) }); allocations >= 15 {
		t.Fatalf("unexpected allocation count %.0f", allocations)
	}
}
