package profiles

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
)

func TestPropertyActiveMemberCannotDisappearSilently(t *testing.T) {
	for i := 0; i < 24; i++ {
		active := fmt.Sprintf("node-%02d", i)
		build := func(filter string) Result {
			data := fmt.Sprintf("proxies: [{name: %s, type: socks5, server: 127.0.0.1, port: 3245},{name: Other, type: socks5, server: 127.0.0.1, port: 4001}]\nproxy-groups: [{name: Main, type: select, include-all-proxies: true, filter: '%s'}]\nrules: ['MATCH,Main']", active, filter)
			r, err := Compile([]byte(data), DefaultOptions())
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		prev := build(".*")
		for _, pattern := range []string{"^Other$", "node", "^" + active + "$"} {
			next := build(pattern)
			for _, live := range []bool{true, false} {
				choice := map[string]string{"Main": active}
				var runtime map[string]string
				if live {
					runtime, choice = choice, nil
				}
				missing := !slices.Contains(next.GroupDetails["Main"].All, active)
				if SubscriptionUpdateRequiresReconnect(prev, next, choice, runtime) != missing {
					t.Fatalf("selection %s, filter %q, live %t, removed %t", active, pattern, live, missing)
				}
			}
		}
	}
}

func TestPropertyDynamicDialerCycles(t *testing.T) {
	for _, all := range []string{"include-all", "include-all-proxies"} {
		for _, filter := range []string{"^Hop$", "^Leaf$", ".*"} {
			body := fmt.Sprintf("proxies: [{name: Hop, type: socks5, server: 127.0.0.1, port: 3123, dialer-proxy: Main},{name: Leaf, type: socks5, server: 127.0.0.1, port: 3333}]\nproxy-groups: [{name: Main,type: select,%s: true,filter: '%s'}]\nrules: ['MATCH,Main']", all, filter)
			_, err := Compile([]byte(body), DefaultOptions())
			if (err != nil) != (filter != "^Leaf$") {
				t.Fatalf("filter %s: %v", filter, err)
			}
		}
	}
}

func TestPropertyInspectMatchesCompile(t *testing.T) {
	for _, sample := range []string{yamlNode, fixtureWG, "proxies: []", "bad: [", yamlNode + "\nrules: ['MATCH,n']\n"} {
		for i := 0; i < 32; i++ {
			o := DefaultOptions()
			o.TunEnabled = i&1 != 0
			o.AIAppsViaVPN = i&2 != 0
			o.Mode = []string{"rule", "global", "all", "direct"}[(i>>2)&3]
			if i&16 != 0 {
				o.ControllerAddr = "127.0.0.1:7897"
			}
			full, fullErr := Compile([]byte(sample), o)
			light, err := Inspect([]byte(sample), o)
			if (fullErr != nil) != (err != nil) || light.Config != nil || len(light.sources) > 0 {
				t.Fatal("inspect skipped validation or retained credentials", i)
			}
			if err == nil {
				want, _ := json.Marshal(full)
				got, _ := json.Marshal(light)
				if !bytes.Equal(got, want) {
					t.Fatal("inspect metadata differs", i)
				}
			}
		}
	}
}
