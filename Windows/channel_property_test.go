package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func testChannel(t *testing.T, platform string, configure func(map[string]any), length int) []byte {
	t.Helper()
	assets := map[string]any{}
	for _, arch := range []string{"amd64", "arm64"} {
		assets[arch] = map[string]any{"sha256": strings.Repeat("a", 64), "size": 400}
	}
	m := map[string]any{"platform": platform, "version": "1.2.0", "forceUpdate": true, "notes": "", "assets": assets}
	if configure != nil {
		configure(m)
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if length > 0 {
		data = append(data, bytes.Repeat([]byte(" "), length-len(data))...)
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	f, err := z.Create("release.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestPropertyChannelMatchesInstaller(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		check := func(b []byte, ok bool) {
			t.Helper()
			u, err := readChannel(b, "1.1.9", arch)
			if (err == nil) != ok || u.Available != ok {
				t.Errorf("%s expected eligible=%v, err=%v", arch, ok, err)
			}
		}
		for n := 65532; n < 65540; n++ {
			check(testChannel(t, "windows", nil, n), n < 65536)
		}
		for _, field := range []string{"notes", "forceUpdate"} {
			check(testChannel(t, "windows", func(m map[string]any) { delete(m, field) }, 0), false)
			check(testChannel(t, "windows", func(m map[string]any) { m[field] = nil }, 0), false)
		}
		for _, cpu := range []string{"amd64", "arm64"} {
			check(testChannel(t, "windows", func(m map[string]any) { delete(m["assets"].(map[string]any), cpu) }, 0), false)
			for _, n := range []int{-1, 0, 1, 512 << 20, 512<<20 + 1} {
				check(testChannel(t, "windows", func(m map[string]any) { m["assets"].(map[string]any)[cpu].(map[string]any)["size"] = n }, 0), n > 0 && n <= 512<<20)
			}
		}
	}
}

func TestPropertyChannelRevocation(t *testing.T) {
	clean := testChannel(t, "windows", nil, 0)
	for i := 1; i <= 32; i++ {
		commented := append(bytes.Clone(clean), bytes.Repeat([]byte{'x'}, i)...)
		commented[len(clean)-2] = byte(i)
		if _, err := readChannel(commented, "1.0.0", "amd64"); err == nil {
			t.Fatal("accepted ZIP comment", i)
		}
	}
	a, b, c := channelDirectHTTP, channelProxyHTTP, channelLocalProxyHTTP
	defer func() { channelDirectHTTP, channelProxyHTTP, channelLocalProxyHTTP = a, b, c }()
	broken := testChannel(t, "windows", func(m map[string]any) { delete(m["assets"].(map[string]any), "arm64") }, 0)
	for _, payload := range [][]byte{broken, clean[:18]} {
		use := &http.Client{Transport: fnRoundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(payload))}, nil
		})}
		channelDirectHTTP, channelProxyHTTP, channelLocalProxyHTTP = use, use, use
		u := &updater{latest: updateInfo{Available: true, Version: "8.0.0"}}
		if _, err := u.check(context.Background()); err == nil || u.info().Available {
			t.Fatal("retained obsolete installer approval")
		}
	}
}
