package profiles

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestPropertyFilterAndDialerAgree(t *testing.T) {
	for _, kind := range []string{"SOCKS5", "socks5", "SoCks5", "http", "HTTP", ""} {
		for _, inc := range []string{".*", "^Leaf$", "^Leaf$\x60^Hop$", "^Hop$\x60^Other$"} {
			for _, exclude := range []string{"^Nothing$", "^Other$\x60^Hop$"} {
				data := fmt.Sprintf("proxies: [{name: Hop, type: socks5, server: 127.0.0.1, port: 3123, dialer-proxy: Main},{name: Leaf, type: http, server: 127.0.0.1, port: 3333}]\nproxy-groups: [{name: Main, type: select, include-all-proxies: true, filter: '%s', exclude-filter: '%s', exclude-type: '%s'}]\nrules: ['MATCH,Main']", inc, exclude, kind)
				_, err := Compile([]byte(data), DefaultOptions())
				cycle := !strings.EqualFold(kind, "socks5") && inc != "^Leaf$" && !strings.Contains(exclude, "Hop")
				if (err != nil) != cycle {
					t.Errorf("type %q include %q exclude %q cycle %v: %v", kind, inc, exclude, cycle, err)
				}
			}
		}
	}
}
func TestPropertyMissingSelectionFallsBack(t *testing.T) {
	for i := 1; i <= 48; i++ {
		build := func(port int) Result {
			body := fmt.Sprintf("proxies: [{name: Fallback, type: socks5, server: 127.0.0.1, port: %d}]\nproxy-groups: [{name: Main, type: select, proxies: [Fallback]}]\nrules: ['MATCH,Main']", port)
			r, err := Compile([]byte(body), DefaultOptions())
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		prev := build(12000 + i)
		saved := map[string]string{"Main": fmt.Sprintf("removed-%d", i)}
		if SubscriptionUpdateRequiresReconnect(prev, prev, saved, nil) || !SubscriptionUpdateRequiresReconnect(prev, build(13000+i), saved, nil) {
			t.Fatalf("ignored fallback after removal %d", i)
		}
	}
}
func TestPropertyIndependentPreviewGroups(t *testing.T) {
	d := newData()
	for i := range 48 {
		d.proxies = append(d.proxies, obj{"name": fmt.Sprintf("n%d", i), "type": "socks5"})
	}
	for i := range 12 {
		d.groups = append(d.groups, obj{"name": fmt.Sprint(i), "type": "select", "include-all-proxies": true, "filter": "^n[0-9]$"})
	}
	var r Result
	d.populateGroups(&r)
	for i := range 12 {
		values := r.GroupDetails[fmt.Sprint(i)].All
		if len(values) != 10 || slices.Contains(values, "changed") {
			t.Fatal("aliased or missing member slice", i)
		}
		values[0] = "changed"
	}
}

func TestPropertyExplicitExclusionsControlReconnect(t *testing.T) {
	build := func(rule string) Result {
		data := "proxies: [{name: A, type: socks5, server: 127.0.0.1, port: 2222}, {name: B, type: http, server: 127.0.0.1, port: 3333}]\nproxy-groups: [{name: Main, type: select, proxies: [A, B]" + rule + "}]\nrules: ['MATCH,Main']"
		r, err := Compile([]byte(data), DefaultOptions())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	original := build("")
	for _, tc := range []struct {
		rule    string
		removed bool
	}{
		{", exclude-type: SOCKS5", true}, {", exclude-type: HTTP", false},
		{", exclude-filter: '^A$'", true}, {", exclude-filter: '^none$\x60^A$'", true},
		{", filter: '^B$'", false}, {", exclude-filter: '^B$'", false},
		{", exclude-type: 'Http|socks5'", true},
	} {
		next := build(tc.rule)
		members := next.GroupDetails["Main"].All
		for _, saved := range []bool{false, true} {
			selected := map[string]string{"Main": "A"}
			stored, live := selected, map[string]string(nil)
			if !saved {
				stored, live = live, selected
			}
			if slices.Contains(members, "A") == tc.removed || SubscriptionUpdateRequiresReconnect(original, next, stored, live) != tc.removed {
				t.Errorf("saved=%t rule %s, members=%v", saved, tc.rule, members)
			}
		}
	}
}

func TestPropertyCoreRegexAndMembership(t *testing.T) {
	nodes := "proxies: [{name: 香港, type: http, server: 127.0.0.1, port: 3101}, {name: B, type: http, server: 127.0.0.1, port: 3102}]\n"
	build := func(kind, ss, exclude string) (Result, error) {
		return Compile([]byte(nodes+"proxy-groups: [{name: G, type: "+kind+", proxies: ["+ss+"], exclude-filter: '"+exclude+"'}]\nrules: ['MATCH,G']"), DefaultOptions())
	}
	for _, tc := range []struct {
		filter string
		want   []string
	}{
		{`^\W`, []string{"香港", "B", "DIRECT"}}, {`^(?=B)`, []string{"香港", "DIRECT"}}, {`^\w+$`, nil}, {`^香港$`, []string{"B", "DIRECT"}},
	} {
		r, err := build("select", "香港,B,DIRECT", tc.filter)
		if err != nil || !slices.Equal(r.GroupDetails["G"].All, tc.want) {
			t.Errorf("%q: got %v err %v", tc.filter, r.GroupDetails["G"], err)
		}
		if err == nil {
			doc, e := yamlValue(r.Config)
			if e != nil {
				t.Fatal(e)
			}
			gs, _ := maps(doc.(obj)["proxy-groups"], 100)
			for _, g := range gs {
				if g["name"] == "G" {
					actual, _ := texts(g["proxies"], 100)
					if len(actual) != 3 {
						t.Fatal("removed declared group members", actual)
					}
				}
			}
		}
	}
	empty, err := build("select", "香港", "^香港$")
	if err != nil {
		t.Fatal(err)
	}
	b, err := build("select", "B", "^香港$")
	if err != nil {
		t.Fatal(err)
	}
	if !SubscriptionUpdateRequiresReconnect(empty, b, nil, nil) {
		t.Fatal("empty became usable")
	}
	for _, kind := range []string{"select", "fallback", "url-test"} {
		if _, err = build(kind, "G,B", "^G$"); err == nil {
			t.Fatal("excluded cycle", kind)
		}
	}
	via := strings.Replace(nodes, "port: 3101", "port: 3101, dialer-proxy: DIRECT", 1)
	r, err := Compile([]byte(via), DefaultOptions())
	if err != nil || strings.Contains(string(r.Config), "dialer-proxy: DIRECT") {
		t.Fatal("literal DIRECT should not create a second hop", err)
	}
}
