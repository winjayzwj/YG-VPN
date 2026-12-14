package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNoHealthyAfterProcessExit(t *testing.T) {
	for _, bridge := range []bool{true, false} {
		e, s := healthEngine(t, func(*http.Request) (*http.Response, error) { return healthResponse("ip=1.1.1.1") })
		waitHealth(t, e.requestProbe(s, probeRegular))
		exited := make(chan struct{})
		if bridge {
			s.bridgeDone = exited
		} else {
			s.process = &child{done: exited}
		}
		if !e.Status().ExitVerified {
			t.Fatal("missing live control")
		}
		close(exited)
		if st := e.Status(); st.ExitVerified || st.ExitIP != "" || st.Health == HealthHealthy {
			t.Error("green after child exit before watch cleanup")
		}
	}
}
func TestTCPConflictingOwner(t *testing.T) {
	for _, ip := range []uint32{0, 0x7f000001} {
		b := make([]byte, 52)
		binary.LittleEndian.PutUint32(b, 2)
		for i := 0; i < 2; i++ {
			row := b[4+i*24:]
			binary.LittleEndian.PutUint32(row, 2)
			binary.BigEndian.PutUint32(row[4:], 0x7f000001)
			binary.BigEndian.PutUint16(row[8:], 12345)
			binary.LittleEndian.PutUint32(row[20:], uint32(i+7))
		}
		binary.BigEndian.PutUint32(b[32:], ip)
		if ok, _ := ownsTCPListener(b, 12345, 7); ok {
			t.Errorf("competing listener %#x accepted", ip)
		}
	}
}
func TestHealthInvalidTrace(t *testing.T) {
	for _, body := range []string{"<html>\nip=1.1.1.1\n</html>", "ip=1.1.1.1\nip=8.8.8.8", "ip=0.0.0.7", "ip=100::abcd", "ip=3fff::1234", "h=portal.invalid\nip=1.1.1.1"} {
		e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) { return healthResponse(body) })
		waitHealth(t, e.requestProbe(s, probeRegular))
		if e.Status().ExitVerified {
			t.Errorf("invalid trace accepted %q", body)
		}
	}
}
func TestNetworkSwitchResetsOldFailures(t *testing.T) {
	e, s := healthEngine(t, func(*http.Request) (*http.Response, error) { return healthResponse("invalid") })
	now := time.Now()
	s.pathHealth(-1, "", now.Add(-time.Minute))
	s.pathHealth(-1, "", now.Add(-30*time.Second))
	e.SetNetworkPath("ethernet")
	waitHealth(t, e.requestProbe(s, probeRegular))
	if e.Status().Health == HealthUnreachable || s.failedProbes != 1 {
		t.Error("old path failures triggered a repair after the first failure on a new path")
	}
}

func TestSelectedPathEvidence(t *testing.T) {
	for _, scenario := range []string{"nested direct", "global direct", "nested proxy", "load balance", "switch", "cycle", "controller down"} {
		t.Run(scenario, func(t *testing.T) {
			var exits, delays, reads atomic.Int32
			e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != "controller.invalid" {
					exits.Add(1)
					return healthResponse("h=www.cloudflare.com\nip=1.1.1.1\nvisit_scheme=https")
				}
				if strings.HasSuffix(r.URL.Path, "/delay") {
					delays.Add(1)
					return healthResponse(`{"delay":22}`)
				}
				switch r.URL.Path {
				case "/proxies/GLOBAL":
					return healthResponse(`{"type":"Selector","now":"DIRECT"}`)
				case "/proxies/primary":
					if scenario == "controller down" {
						return nil, errors.New("controller down")
					}
					return healthResponse(`{"type":"Selector","now":"nested"}`)
				case "/proxies/nested":
					n := reads.Add(1)
					switch scenario {
					case "nested direct":
						return healthResponse(`{"type":"Fallback","now":"DIRECT"}`)
					case "load balance":
						return healthResponse(`{"type":"LoadBalance","all":["provider","DIRECT"]}`)
					case "cycle":
						return healthResponse(`{"type":"Selector","now":"primary"}`)
					case "switch":
						if n > 1 {
							return healthResponse(`{"type":"URLTest","now":"DIRECT"}`)
						}
					}
					return healthResponse(`{"type":"URLTest","now":"provider"}`)
				}
				return nil, errors.New("unexpected request")
			})
			s.groups = []string{"primary", "nested"}
			s.primary = "primary"
			s.isSubscription = true
			s.global = scenario == "global direct"
			waitHealth(t, e.requestProbe(s, probeRegular))
			st := e.Status()
			if scenario == "nested proxy" {
				if !st.ExitVerified || st.ExitIP == "" || st.LatencyMS != 22 || reads.Load() != 2 {
					t.Error("missing proof of stable selected proxy")
				}
				return
			}
			if st.ExitVerified || st.ExitIP != "" || st.Health == HealthHealthy {
				t.Errorf("%s produced a false connection", scenario)
			}
			if scenario != "switch" && (exits.Load() != 0 || delays.Load() != 0) {
				t.Error("probed an unconfirmed or direct route")
			}
			if (scenario == "nested direct" || scenario == "global direct") && st.Evidence.Reason != "direct_selection" {
				t.Error("missing direct selection evidence")
			}
		})
	}
}

func TestStaleExitWithoutAge(t *testing.T) {
	for _, mode := range []string{"old-date", "html-mime", "age-duplicate", "contradictory-member", "new-route-while-failing"} {
		t.Run(mode, func(t *testing.T) {
			var reads atomic.Int32
			e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "controller.invalid" {
					if strings.HasSuffix(r.URL.Path, "/delay") {
						return nil, errors.New("no delay")
					}
					n := reads.Add(1)
					if mode == "contradictory-member" {
						return healthResponse(`{"type":"Selector","now":"n","all":["DIRECT","other"]}`)
					}
					if mode == "new-route-while-failing" && n > 1 {
						return healthResponse(`{"type":"Selector","now":"DIRECT"}`)
					}
					return healthResponse(`{"type":"Selector","now":"n","all":["n"]}`)
				}
				if mode == "new-route-while-failing" {
					return nil, errors.New("down")
				}
				text := "ip=1.1.1.1"
				if r.URL.Host == "api.ipify.org" {
					text = "1.1.1.1"
				}
				res, _ := healthResponse(text)
				res.Header = make(http.Header)
				switch mode {
				case "old-date":
					res.Header.Set("Date", time.Now().UTC().Add(-time.Hour).Format(http.TimeFormat))
				case "html-mime":
					res.Header.Set("Content-Type", "text/html; charset=UTF-8")
				case "age-duplicate":
					res.Header["Age"] = []string{"0", "120"}
				}
				return res, nil
			})
			s.primary = "g"
			s.groups = []string{"g"}
			if mode == "new-route-while-failing" {
				s.failedProbes = 2
				s.firstFailure = time.Now().Add(-time.Minute)
			}
			waitHealth(t, e.requestProbe(s, probeRegular))
			if st := e.Status(); st.ExitVerified || st.Health == HealthUnreachable || st.ExitIP != "" {
				t.Fatalf("accepted inconsistent result: %+v", st)
			}
		})
	}
}

func TestCoreCacheBeforeNetworkProbe(t *testing.T) {
	var posts, exits atomic.Int32
	fail := true
	e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "controller.invalid" {
			if r.URL.Path != "/cache/dns/flush" || r.Method != "POST" {
				t.Error("unrelated cache operation")
			}
			posts.Add(1)
			if fail {
				return nil, errors.New("injected")
			}
			return healthResponse("")
		}
		exits.Add(1)
		return healthResponse("ip=1.1.1.1")
	})
	s.process = &child{done: make(chan struct{})}
	e.SetNetworkPath("a")
	waitHealth(t, e.requestProbe(s, probeRegular))
	if e.Status().ExitVerified || posts.Load() != 1 || exits.Load() != 0 {
		t.Fatal("certified new path with stale DNS")
	}
	fail = false
	waitHealth(t, e.requestProbe(s, probeRegular))
	if !e.Status().ExitVerified || posts.Load() != 2 || exits.Load() != 1 {
		t.Fatal("no bounded cache refresh retry")
	}
	e.SetNetworkPath("a")
	waitHealth(t, e.requestProbe(s, probeRegular))
	if posts.Load() != 2 || exits.Load() != 2 {
		t.Fatal("duplicate invalidation")
	}
}

func TestTUNHandshakeRequiresLiveSession(t *testing.T) {
	for _, mode := range []string{"success", "core", "bridge", "lost-ports", "rejected"} {
		t.Run(mode, func(t *testing.T) {
			core, bridge := make(chan struct{}), make(chan struct{})
			s := &session{ctx: t.Context(), process: &child{done: core}, bridgeDone: bridge}
			handshake := func(ctx context.Context) error {
				switch mode {
				case "core":
					close(core)
				case "bridge":
					close(bridge)
				case "rejected":
					return errors.New("service rejected")
				default:
					return nil
				}
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(time.Second):
					t.Fatal("did not interrupt dead handshake")
					return nil
				}
			}
			err := s.attachTUN(handshake, func() bool { return mode != "lost-ports" })
			if (err == nil) != (mode == "success") {
				t.Fatalf("start result %v", err)
			}
		})
	}
}

func TestCoreVersionRequiresDestinationIsolation(t *testing.T) {
	for _, version := range []string{"v1.19.34", "v1.19.34-yg.1"} {
		_, s := healthEngine(t, func(*http.Request) (*http.Response, error) {
			return healthResponse(`{"version":"` + version + `"}`)
		})
		if err := awaitReady(s); (err == nil) != (version == "v1.19.34-yg.1") {
			t.Fatalf("%s: %v", version, err)
		}
	}
}
