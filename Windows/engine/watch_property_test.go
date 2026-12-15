package engine

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const probeA = "11111111-1111-1111-1111-111111111111"
const probeB = "22222222-2222-2222-2222-222222222222"

func TestPropertyPinGrammar(t *testing.T) {
	for _, pin := range []string{probeA[:35], probeA + "0", probeA + ",", "," + probeB} {
		if validProbePin(pin) {
			t.Fatal("incomplete leaf binding")
		}
	}
	for i := range 35 {
		pin := strings.TrimSuffix(strings.Repeat(probeA+",", i), ",")
		if validProbePin(pin) != (i > 0 && i <= 32) {
			t.Fatal(i)
		}
	}
	for i := range len(probeA) {
		for _, c := range []string{"\r", "\n", " ", ",", "\x00", "z"} {
			if validProbePin(probeA[:i] + c + probeA[i+1:]) {
				t.Fatal("invalid identity accepted", i)
			}
		}
	}
}

func TestPropertyHeartbeatAndEpoch(t *testing.T) {
	now := time.Unix(1799000000, 0)
	for bits := 0; bits < 16; bits++ {
		for _, age := range []time.Duration{-time.Nanosecond, 0, time.Millisecond, 3*time.Second - time.Nanosecond, 3 * time.Second, time.Hour} {
			s := session{watchRoute: true, watchStamp: "route", probeRoute: []string{"route", probeA}, watchTime: now.Add(-age)}
			if bits&1 != 0 {
				s.watchStamp = "other"
			}
			if bits&2 != 0 {
				s.watchStamp = ""
			}
			if bits&4 != 0 {
				s.probeRoute = nil
			}
			if bits&8 != 0 {
				s.watchTime = time.Time{}
			}
			if s.routeCurrent(now) != (bits == 0 && age >= 0 && age < 3*time.Second) {
				t.Fatal(bits, age)
			}
		}
	}
}

func TestPropertyRouteEventRevokesBothSamples(t *testing.T) {
	for _, mode := range []string{"moved", "ABA", "same", "stale", "old tick", "reconnect", "early hint", "lost event", "offline", "direct"} {
		synctest.Test(t, func(t *testing.T) {
			var epoch, exits atomic.Int32
			e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "controller.invalid" {
					if strings.HasSuffix(r.URL.Path, "/delay") {
						if r.Header.Get("X-YG-Probe") != probeA+","+probeB {
							t.Error("unpinned delay")
						}
						return healthResponse(`{"delay":14}`)
					}
					if mode == "direct" && epoch.Load() > 0 {
						return healthResponse(`{"now":"DIRECT","reason":"direct_selection","stamp":"direct"}`)
					}
					return healthResponse(fmt.Sprintf(`{"now":"n","stamp":"route%d","pin":"%s,%s"}`, epoch.Load(), probeA, probeB))
				}
				exits.Add(1)
				if epoch.Load() == 0 {
					return healthResponse("ip=1.1.1.1")
				}
				return healthResponse("ip=8.8.4.4")
			})
			s.primary = "Main"
			s.routeRoot = "Main"
			s.watchRoute = true
			e.observeRoute(s, "route0", time.Now())
			<-e.requestProbe(s, probeRegular)
			if !e.Status().ExitVerified {
				t.Fatal("control", mode)
			}
			epoch.Store(1)
			tick := func() { e.observeRoute(s, "route1", time.Now()) }
			switch mode {
			case "moved", "direct":
				tick()
			case "same":
				e.observeRoute(s, "route0", time.Now())
				if !e.Status().ExitVerified || exits.Load() != 1 {
					t.Fatal("unrelated refresh")
				}
				return
			case "ABA":
				e.observeRoute(s, "other", time.Now())
				tick()
			case "reconnect":
				time.Sleep(4 * time.Second)
				tick()
			case "early hint":
				e.MarkNetworkEvent()
				if e.Status().ExitVerified {
					t.Fatal("stale before debounce")
				}
				tick()
			case "offline":
				e.SetNetworkAvailable(false)
				tick()
			case "lost event":
				time.Sleep(3 * time.Second)
			case "stale":
				e.observeRoute(s, "route1", time.Now().Add(-5*time.Second))
			case "old tick":
				e.observeRoute(s, "route0", time.Now().Add(-time.Millisecond))
			}
			synctest.Wait()
			if st := e.Status(); st.ExitVerified || st.ExitIP != "" {
				t.Fatal("retained stale exit", mode)
			}
			if mode == "stale" || mode == "old tick" || mode == "lost event" || mode == "offline" {
				return
			}
			time.Sleep(400 * time.Millisecond)
			synctest.Wait()
			if mode == "direct" {
				if e.Status().ExitVerified || exits.Load() != 1 {
					t.Fatal("direct path probed")
				}
			} else if st := e.Status(); !st.ExitVerified || st.ExitIP != "8.8.4.4" || exits.Load() != 2 {
				t.Fatalf("%s: fresh path missing %+v exits %d", mode, st, exits.Load())
			}
		})
	}
}

func TestPropertyRawPathChangeDuringProbe(t *testing.T) {
	for i := 1; i <= 12; i++ {
		synctest.Test(t, func(t *testing.T) {
			start, done := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
				if calls.Add(1) == 1 {
					close(start)
					<-done
					return healthResponse("ip=1.1.1.1")
				}
				return healthResponse("ip=8.8.4.4")
			})
			result := e.requestProbe(s, probeRegular)
			<-start
			for j := 0; j < i; j++ {
				e.MarkNetworkEvent()
			}
			close(done)
			synctest.Wait()
			if e.Status().ExitVerified {
				t.Fatal("accepted a cross-epoch reply")
			}
			<-result
			if st := e.Status(); !st.ExitVerified || st.ExitIP != "8.8.4.4" || calls.Load() != 2 {
				t.Fatal("unstable burst", i, st, calls.Load())
			}
		})
	}
}

func TestPropertyWatchDisconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, s := healthEngine(t, func(*http.Request) (*http.Response, error) { return nil, context.Canceled })
		s.watchRoute = true
		s.primary = "Main"
		s.watchStamp = "A"
		s.watchTime = time.Now()
		e.status.recordProbe(s, pathResult{route: []string{"A", probeA}, ip: "1.1.1.1", checked: time.Now()})
		if !e.Status().ExitVerified {
			t.Fatal("control")
		}
		go e.traffic(s)
		synctest.Wait()
		if e.Status().ExitVerified || e.Status().ExitIP != "" {
			t.Fatal("unobserved route accepted")
		}
		s.cancel()
	})
}

func TestPropertyPathHintPrecedesScheduledProbe(t *testing.T) {
	for n := range 8 {
		var flushed atomic.Int32
		e, s := healthEngine(t, func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/cache/dns/flush" {
				flushed.Add(1)
				return healthResponse("{}")
			}
			return nil, context.DeadlineExceeded
		})
		s.process = &child{done: make(chan struct{})}
		s.failedProbes = 2
		s.firstFailure = time.Now().Add(-time.Minute)
		for j := 0; j <= n; j++ {
			e.MarkNetworkEvent()
		}
		waitHealth(t, e.requestProbe(s, probeRegular))
		if flushed.Load() != 1 || s.failedProbes != 1 || e.Status().Health == HealthUnreachable {
			t.Fatalf("burst %d, flush=%d failures=%d", n+1, flushed.Load(), s.failedProbes)
		}
	}
}
