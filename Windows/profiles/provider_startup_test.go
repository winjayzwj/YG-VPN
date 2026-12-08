package profiles

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeRuleFeed func(*http.Request) (*http.Response, error)

func (f fakeRuleFeed) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTUNRuleProviderActivationAndRefresh(t *testing.T) {
	const raw = yamlNode + "\nrule-providers: {policy: {type: http, behavior: classical, format: text, url: https://example.org/private}}\nrules: ['RULE-SET,policy,n']"
	o := DefaultOptions()
	o.TunEnabled = true
	result, e := Compile([]byte(raw), o)
	if e != nil {
		t.Fatal(e)
	}
	source := result.sources[0]
	content := "OR,((SRC-IP-CIDR,192.0.2.0/24),(NETWORK,UDP))"
	calls := 0
	client := &http.Client{Transport: fakeRuleFeed(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(content)), Header: make(http.Header)}, nil
	})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	if e := result.activateProviders(ctx, dir, client); e == nil || result.gateway != nil {
		t.Fatal("invalid first snapshot activated")
	}
	path := filepath.Join(dir, "providers", "rule-"+source.Key+".text")
	if _, e := os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("failed activation installed a snapshot")
	}
	content = "DOMAIN,first.example.org\nDOMAIN,second.example.org"
	if e := result.activateProviders(ctx, dir, client); e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(path)
	if e != nil || string(data) != content || result.RequiredRuleProviders["policy"] != 2 {
		t.Fatal("wrong startup snapshot/count")
	}
	content = "PROCESS-NAME,Example.exe"
	for range 2 {
		body, status, e := result.gateway.payload(ctx, source)
		if e != nil || status != 200 || string(body) != string(data) || calls != 2 {
			t.Fatal("startup changed before verification")
		}
	}
	result.ConfirmProviderStartup()
	body, _, e := result.gateway.payload(ctx, source)
	if e != nil || string(body) != string(data) || result.ProviderErrors()["rules/policy"] == "" {
		t.Fatal("failed refresh discarded good rules or hid the error")
	}
	for _, sensitive := range []string{
		"SRC-PORT,443",
		"AND,((NETWORK,UDP),(IP-CIDR6,2001:db8::/32,src))",
		"NOT,((GEOIP,CN,no-resolve,src))",
	} {
		content = sensitive
		body, _, e = result.gateway.payload(ctx, source)
		if e != nil || string(body) != string(data) || result.ProviderErrors()["rules/policy"] == "" {
			t.Fatal("source-sensitive refresh replaced the verified snapshot", sensitive)
		}
	}
	content = "DOMAIN,new.example.org"
	body, _, e = result.gateway.payload(ctx, source)
	if e != nil || string(body) != content || len(result.ProviderErrors()) != 0 {
		t.Fatal("refresh did not recover")
	}
}
