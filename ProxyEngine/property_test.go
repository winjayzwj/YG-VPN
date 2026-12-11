package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Property-Based Regression Test Suite for ProxyEngine (Go Helper Daemon & Relay Bridge).
// Covers every historical bug fixed in ProxyEngine across randomized multi-service topologies,
// port changes, third-party Clash Party takeovers, path traversal attacks, and relay injections.

func TestPropertySystemProxyPreservesOriginalAndNeverClobbersClashParty(t *testing.T) {
	// Maps commit 356fc77:
	// - Original system proxy owner is preserved across arbitrary YG port changes.
	// - Clearing only touches schemes still pointing to YG's written loopback port.
	// - Any scheme taken over by Clash Party (or another proxy manager) is NEVER clobbered.
	// - Clearing an empty snapshot is a strict no-op (zero networksetup calls).
	rng := rand.New(rand.NewSource(0x356fc77))

	for trial := 0; trial < 80; trial++ {
		numSvcs := 1 + rng.Intn(4)
		order := make([]string, 0, numSvcs)
		initial := make(map[string]macServiceProxyState, numSvcs)
		livePorts := map[int]bool{}

		for s := 0; s < numSvcs; s++ {
			name := fmt.Sprintf("Service-%d", s)
			order = append(order, name)
			var st macServiceProxyState
			mode := rng.Intn(4)
			switch mode {
			case 0:
				// Clean / no prior proxy
			case 1:
				// Clash Party active on a random live port
				clashPort := 7890 + rng.Intn(5)
				livePorts[clashPort] = true
				st.Web = macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: clashPort}
				st.SecureWeb = macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: clashPort}
				st.SOCKS = macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: clashPort}
				st.BypassDomains = []string{"127.0.0.1", "localhost", "*.clash.local"}
			case 2:
				// Corporate PAC + AutoDiscovery
				st.AutoProxyEnabled = true
				st.AutoProxyURL = "http://pac.corp.local/proxy.pac"
				st.AutoDiscoveryOn = true
				st.BypassDomains = []string{"*.corp.local"}
			case 3:
				// Stale dead loopback proxy (port is NOT listening)
				st.Web = macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 19999}
				st.SecureWeb = macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 19999}
			}
			initial[name] = st
		}

		fakeNet := newFakeNetworkSetup(initial, order)
		dir := shortTempDir(t, "ygprop-")
		snapPath := filepath.Join(dir, "proxy-snapshot.json")
		ctx, cancel := context.WithCancel(context.Background())
		srv := newHelperServer(ctx, helperOptions{
			SocketPath:        filepath.Join(dir, "helper.sock"),
			ProxySnapshotPath: snapPath,
			RunNetworkSetup:   fakeNet.run,
			LoopbackPortAlive: func(port int) bool { return livePorts[port] },
			FlushDNSCache:     func() {},
		})

		// Property 0: Clearing with empty snapshot is a strict no-op (zero networksetup calls).
		callsBefore := fakeNet.calls
		srv.clearSystemProxyLocked()
		if fakeNet.calls != callsBefore {
			cancel()
			t.Fatalf("trial %d: empty snapshot clear invoked networksetup %d times", trial, fakeNet.calls-callsBefore)
		}

		// Apply 1..3 consecutive YG port changes (simulating user changing mixedPort while connected).
		steps := 1 + rng.Intn(3)
		lastHTTP, lastSOCKS := 0, 0
		for k := 0; k < steps; k++ {
			httpPort := 17890 + k*2 + rng.Intn(2)
			socksPort := 17990 + k*2 + rng.Intn(2)
			lastHTTP, lastSOCKS = httpPort, socksPort
			if err := srv.setSystemProxy(httpPort, socksPort, peerCredentials{}); err != nil {
				cancel()
				t.Fatalf("trial %d step %d: setSystemProxy failed: %v", trial, k, err)
			}
		}

		// Optionally simulate Clash Party taking over a subset of schemes on a subset of services.
		takeoverPort := 27890 + rng.Intn(10)
		livePorts[takeoverPort] = true
		takeoverWeb := make(map[string]bool)
		takeoverHTTPS := make(map[string]bool)
		takeoverSOCKS := make(map[string]bool)
		takeoverBypass := make(map[string][]string)
		takeoverPAC := make(map[string]bool)
		for _, name := range order {
			fakeNet.mu.Lock()
			st := fakeNet.services[name]
			if rng.Intn(3) == 0 {
				st.Web = macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: takeoverPort}
				takeoverWeb[name] = true
			}
			if rng.Intn(3) == 0 {
				st.SecureWeb = macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: takeoverPort}
				takeoverHTTPS[name] = true
			}
			if rng.Intn(3) == 0 {
				st.SOCKS = macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: takeoverPort}
				takeoverSOCKS[name] = true
			}
			if takeoverWeb[name] || takeoverHTTPS[name] || takeoverSOCKS[name] {
				customBypass := []string{"127.0.0.1", "*.clash-takeover.local"}
				st.BypassDomains = append([]string(nil), customBypass...)
				takeoverBypass[name] = customBypass
				if rng.Intn(2) == 0 {
					st.AutoProxyEnabled = true
					st.AutoProxyURL = "http://127.0.0.1:27890/pac"
					takeoverPAC[name] = true
				}
			}
			fakeNet.mu.Unlock()
		}

		// Clear YG system proxy.
		srv.clearSystemProxyLocked()
		cancel()

		// Verify invariants for every service & every scheme.
		for _, name := range order {
			got := fakeNet.state(name)
			wantOrig := initial[name]
			// Expected endpoint helper: if taken over, MUST stay at takeoverPort; else MUST restore original (or off if original was dead loopback).
			checkScheme := func(scheme string, takenOver bool, actual, orig macProxyEndpoint, ygPort int) {
				if takenOver {
					if !actual.Enabled || actual.Server != "127.0.0.1" || actual.Port != takeoverPort {
						t.Fatalf("trial %d svc %s %s: clobbered third-party takeover! got=%+v want=127.0.0.1:%d",
							trial, name, scheme, actual, takeoverPort)
					}
					return
				}
				// Must never leave YG's own port behind
				if actual.Enabled && actual.Server == "127.0.0.1" && actual.Port == ygPort {
					t.Fatalf("trial %d svc %s %s: YG port %d leaked after clear! got=%+v",
						trial, name, scheme, ygPort, actual)
				}
				// If original was a dead loopback, helper intentionally disables it rather than restoring a broken proxy
				if orig.Enabled && (orig.Server == "127.0.0.1" || orig.Server == "localhost") && !livePorts[orig.Port] {
					if actual.Enabled {
						t.Fatalf("trial %d svc %s %s: dead loopback orig=%+v should be forced off, got=%+v",
							trial, name, scheme, orig, actual)
					}
					return
				}
				if orig.Enabled {
					if !reflect.DeepEqual(actual, orig) {
						t.Fatalf("trial %d svc %s %s: original proxy not restored! got=%+v want=%+v",
							trial, name, scheme, actual, orig)
					}
				} else if actual.Enabled {
					t.Fatalf("trial %d svc %s %s: originally disabled scheme left enabled! got=%+v",
						trial, name, scheme, actual)
				}
			}

			checkScheme("web", takeoverWeb[name], got.Web, wantOrig.Web, lastHTTP)
			checkScheme("secureWeb", takeoverHTTPS[name], got.SecureWeb, wantOrig.SecureWeb, lastHTTP)
			checkScheme("socks", takeoverSOCKS[name], got.SOCKS, wantOrig.SOCKS, lastSOCKS)

			anyTakeover := takeoverWeb[name] || takeoverHTTPS[name] || takeoverSOCKS[name]
			if anyTakeover {
				if !reflect.DeepEqual(got.BypassDomains, takeoverBypass[name]) {
					t.Fatalf("trial %d svc %s: clobbered third-party BypassDomains! got=%v want=%v",
						trial, name, got.BypassDomains, takeoverBypass[name])
				}
				if takeoverPAC[name] && (!got.AutoProxyEnabled || got.AutoProxyURL != "http://127.0.0.1:27890/pac") {
					t.Fatalf("trial %d svc %s: clobbered third-party PAC! got=(%v, %q)",
						trial, name, got.AutoProxyEnabled, got.AutoProxyURL)
				}
			} else {
				if !reflect.DeepEqual(got.BypassDomains, wantOrig.BypassDomains) {
					t.Fatalf("trial %d svc %s: original BypassDomains not restored! got=%v want=%v",
						trial, name, got.BypassDomains, wantOrig.BypassDomains)
				}
				if got.AutoProxyEnabled != wantOrig.AutoProxyEnabled ||
					got.AutoProxyURL != wantOrig.AutoProxyURL ||
					got.AutoDiscoveryOn != wantOrig.AutoDiscoveryOn {
					t.Fatalf("trial %d svc %s: original PAC/AutoDiscovery not restored! got=(%v,%q,%v) want=(%v,%q,%v)",
						trial, name, got.AutoProxyEnabled, got.AutoProxyURL, got.AutoDiscoveryOn,
						wantOrig.AutoProxyEnabled, wantOrig.AutoProxyURL, wantOrig.AutoDiscoveryOn)
				}
			}
		}
	}
}

func assertProxyStateRestored(t *testing.T, label string, got, want macServiceProxyState) {
	t.Helper()
	checkEp := func(scheme string, g, w macProxyEndpoint) {
		if w.Enabled {
			if !reflect.DeepEqual(g, w) {
				t.Fatalf("%s %s: got=%+v want=%+v", label, scheme, g, w)
			}
		} else if g.Enabled {
			t.Fatalf("%s %s: expected disabled, got=%+v", label, scheme, g)
		}
	}
	checkEp("web", got.Web, want.Web)
	checkEp("secureWeb", got.SecureWeb, want.SecureWeb)
	checkEp("socks", got.SOCKS, want.SOCKS)
	if got.AutoProxyEnabled != want.AutoProxyEnabled ||
		got.AutoProxyURL != want.AutoProxyURL ||
		got.AutoDiscoveryOn != want.AutoDiscoveryOn ||
		!reflect.DeepEqual(got.BypassDomains, want.BypassDomains) {
		t.Fatalf("%s shared settings mismatch:\n got=%+v\nwant=%+v", label, got, want)
	}
}

func TestPropertySystemProxyMidwayFailureAndPartialTakeoverGuards(t *testing.T) {
	assertRestoredState := assertProxyStateRestored

	profiles := []struct {
		name  string
		state macServiceProxyState
	}{
		{
			name: "corp_pac",
			state: macServiceProxyState{
				AutoProxyEnabled: true,
				AutoProxyURL:     "http://pac.corp.local/proxy.pac",
				AutoDiscoveryOn:  true,
				BypassDomains:    []string{"*.corp.local", "<local>"},
			},
		},
		{
			name: "clash_7890",
			state: macServiceProxyState{
				Web:           macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
				SecureWeb:     macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
				SOCKS:         macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890},
				BypassDomains: []string{"127.0.0.1", "localhost", "*.clash.local"},
			},
		},
	}

	t.Run("midway_transient_failure_rolls_back_original", func(t *testing.T) {
		for _, prof := range profiles {
			for failAt := 0; failAt <= 8; failAt++ {
				fakeNet := newFakeNetworkSetup(map[string]macServiceProxyState{"Wi-Fi": prof.state}, []string{"Wi-Fi"})
				dir := shortTempDir(t, "ygmid-")
				snapPath := filepath.Join(dir, "proxy-snapshot.json")
				setCount := 0
				ctx, cancel := context.WithCancel(context.Background())
				srv := newHelperServer(ctx, helperOptions{
					SocketPath:        filepath.Join(dir, "helper.sock"),
					ProxySnapshotPath: snapPath,
					LoopbackPortAlive: func(port int) bool { return port == 7890 },
					FlushDNSCache:     func() {},
					RunNetworkSetup: func(args ...string) ([]byte, error) {
						if len(args) > 1 && args[1] == "Wi-Fi" && strings.HasPrefix(args[0], "-set") {
							idx := setCount
							setCount++
							if idx == failAt {
								return nil, errors.New("simulated transient networksetup failure")
							}
						}
						return fakeNet.run(args...)
					},
				})
				err := srv.setSystemProxy(17894, 17895, peerCredentials{})
				cancel()
				if err == nil {
					// Diff-skip issued fewer writes than failAt: the failure point is unreachable.
					if setCount > failAt {
						t.Fatalf("%s failAt=%d: write %d failed but setSystemProxy reported success", prof.name, failAt, failAt)
					}
					continue
				}
				assertRestoredState(t, fmt.Sprintf("%s/failAt=%d", prof.name, failAt), fakeNet.state("Wi-Fi"), prof.state)
				if _, statErr := os.Stat(snapPath); !os.IsNotExist(statErr) {
					t.Fatalf("%s failAt=%d: expected snapshot removed after rollback, statErr=%v", prof.name, failAt, statErr)
				}
			}
		}
	})

	t.Run("midway_persistent_failure_retains_snapshot_for_clear_and_retry", func(t *testing.T) {
		for _, prof := range profiles {
			for _, recovery := range []string{"clear", "retry_then_clear"} {
				for failAt := 1; failAt <= 8; failAt++ {
					fakeNet := newFakeNetworkSetup(map[string]macServiceProxyState{"Wi-Fi": prof.state}, []string{"Wi-Fi"})
					dir := shortTempDir(t, "ygpers-")
					snapPath := filepath.Join(dir, "proxy-snapshot.json")
					setCount := 0
					failWrites := true
					ctx, cancel := context.WithCancel(context.Background())
					srv := newHelperServer(ctx, helperOptions{
						SocketPath:        filepath.Join(dir, "helper.sock"),
						ProxySnapshotPath: snapPath,
						ProcessAlive:      func(int) bool { return true },
						LoopbackPortAlive: func(port int) bool { return port == 7890 },
						FlushDNSCache:     func() {},
						RunNetworkSetup: func(args ...string) ([]byte, error) {
							if failWrites && len(args) > 1 && args[1] == "Wi-Fi" && strings.HasPrefix(args[0], "-set") {
								idx := setCount
								setCount++
								if idx >= failAt {
									return nil, errors.New("simulated persistent networksetup failure")
								}
							}
							return fakeNet.run(args...)
						},
					})
					creds := peerCredentials{}
					if err := srv.setSystemProxy(17894, 17895, creds); err == nil {
						cancel()
						// Diff-skip issued fewer writes than failAt: the failure point is unreachable.
						if setCount > failAt {
							t.Fatalf("%s/%s failAt=%d: writes failed but setSystemProxy reported success", prof.name, recovery, failAt)
						}
						continue
					}
					persisted, ok := loadProxySnapshotFile(snapPath)
					if !ok || !persisted.Services["Wi-Fi"].Partial {
						cancel()
						t.Fatalf("%s/%s failAt=%d: expected persisted Partial snapshot, ok=%v persisted=%+v", prof.name, recovery, failAt, ok, persisted)
					}

					failWrites = false
					if recovery == "retry_then_clear" {
						if err := srv.setSystemProxy(17894, 17895, creds); err != nil {
							cancel()
							t.Fatalf("%s/%s failAt=%d: retry setSystemProxy failed: %v", prof.name, recovery, failAt, err)
						}
					}
					if err := srv.clearSystemProxy(); err != nil {
						cancel()
						t.Fatalf("%s/%s failAt=%d: clearSystemProxy failed: %v", prof.name, recovery, failAt, err)
					}
					cancel()
					assertRestoredState(t, fmt.Sprintf("%s/%s/failAt=%d", prof.name, recovery, failAt), fakeNet.state("Wi-Fi"), prof.state)
					if _, statErr := os.Stat(snapPath); !os.IsNotExist(statErr) {
						t.Fatalf("%s/%s failAt=%d: expected snapshot deleted after recovery, statErr=%v", prof.name, recovery, failAt, statErr)
					}
				}
			}
		}
	})

	t.Run("partial_clash_takeover_preserves_bypass_and_pac", func(t *testing.T) {
		for _, takenScheme := range []string{"web", "secureWeb", "socks"} {
			orig := macServiceProxyState{
				AutoProxyEnabled: true,
				AutoProxyURL:     "http://pac.corp.local/proxy.pac",
				AutoDiscoveryOn:  true,
				BypassDomains:    []string{"*.corp.local"},
			}
			fakeNet := newFakeNetworkSetup(map[string]macServiceProxyState{"Ethernet": orig}, []string{"Ethernet"})
			ctx, cancel := context.WithCancel(context.Background())
			srv := newHelperServer(ctx, helperOptions{
				RunNetworkSetup:   fakeNet.run,
				ProcessAlive:      func(int) bool { return true },
				LoopbackPortAlive: func(port int) bool { return port == 7890 },
				FlushDNSCache:     func() {},
			})
			creds := peerCredentials{}
			if err := srv.setSystemProxy(17894, 17895, creds); err != nil {
				cancel()
				t.Fatalf("setSystemProxy (%s): %v", takenScheme, err)
			}

			clashEP := macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890}
			clashBypass := []string{"127.0.0.1", "localhost", "*.clash-live.local"}
			clashPAC := "http://127.0.0.1:7890/pac"
			fakeNet.mu.Lock()
			st := fakeNet.services["Ethernet"]
			switch takenScheme {
			case "web":
				st.Web = clashEP
			case "secureWeb":
				st.SecureWeb = clashEP
			case "socks":
				st.SOCKS = clashEP
			}
			st.BypassDomains = append([]string(nil), clashBypass...)
			st.AutoProxyEnabled = true
			st.AutoProxyURL = clashPAC
			fakeNet.mu.Unlock()

			if err := srv.clearSystemProxy(); err != nil {
				cancel()
				t.Fatalf("clearSystemProxy (%s): %v", takenScheme, err)
			}
			cancel()

			got := fakeNet.state("Ethernet")
			check := func(name string, ep macProxyEndpoint) {
				if name == takenScheme {
					if !reflect.DeepEqual(ep, clashEP) {
						t.Fatalf("takenScheme=%s: %s clobbered: got=%+v want=%+v", takenScheme, name, ep, clashEP)
					}
				} else if ep.Enabled {
					t.Fatalf("takenScheme=%s: non-taken YG scheme %s left enabled: %+v", takenScheme, name, ep)
				}
			}
			check("web", got.Web)
			check("secureWeb", got.SecureWeb)
			check("socks", got.SOCKS)
			if !reflect.DeepEqual(got.BypassDomains, clashBypass) {
				t.Fatalf("takenScheme=%s: Clash BypassDomains clobbered! got=%v want=%v", takenScheme, got.BypassDomains, clashBypass)
			}
			if !got.AutoProxyEnabled || got.AutoProxyURL != clashPAC || got.AutoDiscoveryOn {
				t.Fatalf("takenScheme=%s: Clash PAC/AutoDiscovery clobbered! got=(%v,%q,%v)", takenScheme, got.AutoProxyEnabled, got.AutoProxyURL, got.AutoDiscoveryOn)
			}
		}
	})
}

func TestPropertySystemProxyDiffSkipWrites(t *testing.T) {
	// - Repeating setSystemProxy with unchanged ports issues ZERO networksetup writes.
	// - Changing both ports rewrites only the 3 endpoint server/port items per service.
	// - Clear still restores every original exactly (Clash, PAC, bypass), including after a failed read.
	rng := rand.New(rand.NewSource(0xd1ff5))
	for trial := 0; trial < 40; trial++ {
		numSvcs := 1 + rng.Intn(4)
		order := make([]string, 0, numSvcs)
		initial := make(map[string]macServiceProxyState, numSvcs)
		for i := 0; i < numSvcs; i++ {
			name := fmt.Sprintf("Service-%d", i)
			order = append(order, name)
			var st macServiceProxyState
			switch rng.Intn(3) {
			case 1:
				clash := macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890}
				st.Web, st.SecureWeb, st.SOCKS = clash, clash, clash
				st.BypassDomains = []string{"127.0.0.1", "localhost", "*.clash.local"}
			case 2:
				st.AutoProxyEnabled = true
				st.AutoProxyURL = "http://pac.corp.local/proxy.pac"
				st.AutoDiscoveryOn = true
				st.BypassDomains = []string{"*.corp.local"}
			}
			initial[name] = st
		}
		fakeNet := newFakeNetworkSetup(initial, order)
		var writes atomic.Int32
		var failReads atomic.Bool
		dir := shortTempDir(t, "ygdiff-")
		ctx, cancel := context.WithCancel(context.Background())
		srv := newHelperServer(ctx, helperOptions{
			SocketPath:        filepath.Join(dir, "helper.sock"),
			ProxySnapshotPath: filepath.Join(dir, "proxy-snapshot.json"),
			LoopbackPortAlive: func(port int) bool { return port == 7890 },
			FlushDNSCache:     func() {},
			RunNetworkSetup: func(args ...string) ([]byte, error) {
				if strings.HasPrefix(args[0], "-set") {
					writes.Add(1)
				}
				if failReads.Load() && args[0] == "-getproxybypassdomains" {
					return nil, errors.New("simulated read failure")
				}
				return fakeNet.run(args...)
			},
		})
		set := func(httpPort, socksPort int) int32 {
			t.Helper()
			writes.Store(0)
			if err := srv.setSystemProxy(httpPort, socksPort, peerCredentials{}); err != nil {
				cancel()
				t.Fatalf("trial %d: setSystemProxy(%d,%d): %v", trial, httpPort, socksPort, err)
			}
			return writes.Load()
		}

		if w := set(17894, 17895); w == 0 {
			cancel()
			t.Fatalf("trial %d: initial takeover issued no writes", trial)
		}
		for k := 0; k < 3; k++ {
			if w := set(17894, 17895); w != 0 {
				cancel()
				t.Fatalf("trial %d: repeat setSystemProxy with same ports issued %d writes, want 0", trial, w)
			}
		}
		if w := set(17896, 17897); w != int32(3*numSvcs) {
			cancel()
			t.Fatalf("trial %d: port change issued %d writes, want %d", trial, w, 3*numSvcs)
		}
		// A failed read must disable diff-skip (never assume an unread item already matches).
		failReads.Store(true)
		if w := set(17896, 17897); w != int32(9*numSvcs) {
			cancel()
			t.Fatalf("trial %d: set with failed reads issued %d writes, want %d", trial, w, 9*numSvcs)
		}
		failReads.Store(false)

		if err := srv.clearSystemProxy(); err != nil {
			cancel()
			t.Fatalf("trial %d: clearSystemProxy: %v", trial, err)
		}
		cancel()
		for _, name := range order {
			assertProxyStateRestored(t, fmt.Sprintf("trial %d svc %s", trial, name), fakeNet.state(name), initial[name])
		}
	}
}

func TestHelperCodeSignCacheSkipsRepeatVerifyAndInvalidatesOnChange(t *testing.T) {
	fakeHome := t.TempDir()
	appExec, _ := createFakeAppBundle(t, filepath.Join(fakeHome, "dev"))
	realExec, err := filepath.EvalSymlinks(appExec)
	if err != nil {
		t.Fatalf("eval symlinks: %v", err)
	}
	creds := peerCredentials{PID: os.Getpid(), UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), ExecPath: appExec}

	var calls atomic.Int32
	var reject atomic.Bool
	sockPath := filepath.Join(shortTempDir(t, "ygcc-"), "h.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := newHelperServer(ctx, helperOptions{
		SocketPath:    sockPath,
		PeerCreds:     func(*net.UnixConn) (peerCredentials, error) { return creds, nil },
		LookupHomeDir: func(uint32) (string, error) { return fakeHome, nil },
		VerifyCodeSign: func(targetPath, expectedIdentifier string) error {
			calls.Add(1)
			if targetPath != realExec || expectedIdentifier != helperCallerBundleID {
				return fmt.Errorf("unexpected verifier args %q %q", targetPath, expectedIdentifier)
			}
			if reject.Load() {
				return errors.New("code signature verification failed: invalid signature")
			}
			return nil
		},
	})
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.serve(ctx) }()
	waitForSocket(t, sockPath)
	ping := func(wantOK bool, wantCalls int32, step string) {
		t.Helper()
		resp := sendHelperRequest(t, sockPath, helperRequest{Action: "ping"})
		if resp.OK != wantOK {
			t.Fatalf("%s: ping OK=%v want %v (%+v)", step, resp.OK, wantOK, resp)
		}
		if got := calls.Load(); got != wantCalls {
			t.Fatalf("%s: verifier calls=%d want %d", step, got, wantCalls)
		}
	}

	// 1. Repeated IPC calls verify the signature exactly once.
	for i := 0; i < 5; i++ {
		ping(true, 1, fmt.Sprintf("repeat ping %d", i))
	}

	// 2. mtime change invalidates the cached verdict.
	future := time.Now().Add(5 * time.Second)
	if err := os.Chtimes(realExec, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	ping(true, 2, "after mtime change")
	ping(true, 2, "cached after mtime change")

	// 3. Content tampering invalidates the cache and a rejection is never cached.
	reject.Store(true)
	f, err := os.OpenFile(realExec, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatalf("open exec: %v", err)
	}
	_, werr := f.WriteString("# tampered\n")
	f.Close()
	if werr != nil {
		t.Fatalf("tamper exec: %v", werr)
	}
	ping(false, 3, "after tamper")
	ping(false, 4, "rejection not cached")
	reject.Store(false)
	ping(true, 5, "re-verified after fix")
	ping(true, 5, "cached after re-verify")

	cancel()
	if err := <-serveDone; err != nil {
		t.Fatalf("serve exited with error: %v", err)
	}
}

func TestPropertyValidateRelayConfigRejectsAllInjectionsAndAcceptsValid(t *testing.T) {
	rng := rand.New(rand.NewSource(0x6201ac3))
	dir := shortTempDir(t, "ygrelay-")
	validKey := filepath.Join(dir, "id_ed25519")
	validHosts := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(validKey, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(validHosts, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Valid configs ALWAYS succeed
	validHostsPool := []string{"198.51.100.10", "203.0.113.5", "2001:db8::1", "relay.example.com", "sub-1.jp.example.org"}
	for i := 0; i < 150; i++ {
		cfg := relayConfig{
			Host:           validHostsPool[rng.Intn(len(validHostsPool))],
			User:           fmt.Sprintf("user_%d.relay-%d", i, rng.Intn(10)),
			Port:           1 + rng.Intn(65535),
			IdentityFile:   validKey,
			KnownHostsFile: validHosts,
		}
		if _, _, err := validateRelayConfig(cfg); err != nil {
			t.Fatalf("valid relay config rejected: %+v -> %v", cfg, err)
		}
	}

	// 2. Host option/shell/multicast/unspecified injections ALWAYS fail
	badHosts := []string{
		"", "-oProxyCommand=id", "-v", "0.0.0.0", "224.0.0.1", "239.255.255.250",
		"::", "ff02::1", "host name", "host;id", "host$(id)", "host'quote", "host\"quote",
		"host/path", "host\\path", "host@user", "host%20", "host$var", ".leadingdot", "trailing.",
	}
	for _, h := range badHosts {
		cfg := relayConfig{Host: h, User: "ygrelay", Port: 22, IdentityFile: validKey, KnownHostsFile: validHosts}
		if _, _, err := validateRelayConfig(cfg); err == nil {
			t.Fatalf("malicious relay host %q was unexpectedly accepted", h)
		}
	}

	// 3. User option/traversal injections ALWAYS fail
	badUsers := []string{"", "-oEvil", ".", "..", "user name", "root;id", "user/x", "user$1"}
	for _, u := range badUsers {
		cfg := relayConfig{Host: "198.51.100.10", User: u, Port: 22, IdentityFile: validKey, KnownHostsFile: validHosts}
		if _, _, err := validateRelayConfig(cfg); err == nil {
			t.Fatalf("malicious relay user %q was unexpectedly accepted", u)
		}
	}

	// 4. Relative, traversal, trailing-slash, whitespace-padded, or ssh_config expanding paths ALWAYS fail
	badPaths := []string{
		"", "relative/key", dir + "/../etc/passwd", dir + "/", "/tmp/a'b",
		" /tmp/key", "/tmp/key ",
		"/tmp/$HOME/key", "/tmp/%r/key", "/tmp/a\"b", "/tmp/a\\b", "/tmp/a\nb",
	}
	for _, p := range badPaths {
		for _, cfg := range []relayConfig{
			{Host: "198.51.100.10", User: "ygrelay", Port: 22, IdentityFile: p, KnownHostsFile: validHosts},
			{Host: "198.51.100.10", User: "ygrelay", Port: 22, IdentityFile: validKey, KnownHostsFile: p},
		} {
			if _, _, err := validateRelayConfig(cfg); err == nil {
				t.Fatalf("malicious relay path %q was unexpectedly accepted", p)
			}
		}
	}
}

func TestPropertyValidateStartPathsBlocksTraversalAndForeignPaths(t *testing.T) {
	rng := rand.New(rand.NewSource(0x70a74))
	root := shortTempDir(t, "ygpaths-")
	appExec, mihomoPath := createFakeAppBundle(t, root)
	workDir, configPath, controlSocket := createFakeAppSupport(t, root)

	// Valid baseline passes
	req := helperRequest{
		Action:        "start",
		MihomoPath:    mihomoPath,
		WorkDir:       workDir,
		ConfigPath:    configPath,
		ControlSocket: controlSocket,
	}
	creds := peerCredentials{PID: os.Getpid(), UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), ExecPath: appExec}
	if _, err := validateStartPathsWithVerifier(req, creds, root, func(_, _ string) error { return nil }); err != nil {
		t.Fatalf("valid start paths rejected: %v", err)
	}

	// Create a symlink escaping workDir -> MUST be rejected
	outsideFile := filepath.Join(root, "outside.yaml")
	_ = os.WriteFile(outsideFile, []byte("mode: rule\n"), 0o600)
	symlinkCfg := filepath.Join(workDir, "evil.yaml")
	_ = os.Symlink(outsideFile, symlinkCfg)

	badReqs := []helperRequest{
		{MihomoPath: "/bin/sh", WorkDir: workDir, ConfigPath: configPath, ControlSocket: controlSocket},
		{MihomoPath: mihomoPath, WorkDir: "/tmp", ConfigPath: configPath, ControlSocket: controlSocket},
		{MihomoPath: mihomoPath, WorkDir: workDir, ConfigPath: symlinkCfg, ControlSocket: controlSocket},
		{MihomoPath: mihomoPath, WorkDir: workDir, ConfigPath: filepath.Join(workDir, "..", "outside.yaml"), ControlSocket: controlSocket},
		{MihomoPath: mihomoPath, WorkDir: workDir, ConfigPath: configPath, ControlSocket: "/tmp/evil.sock"},
	}
	for i, br := range badReqs {
		_ = rng.Intn(10)
		if _, err := validateStartPathsWithVerifier(br, creds, root, func(_, _ string) error { return nil }); err == nil {
			t.Fatalf("bad start path case %d unexpectedly accepted: %+v", i, br)
		}
	}
}

func TestPropertyUDPPinEndpointAndErrorClassificationInvariants(t *testing.T) {
	rng := rand.New(rand.NewSource(0x0d0b1d))

	// Property 1: isNetworkChangeUDPError(e) => isTransientUDPError(e) for all syscall errors
	errnos := []syscall.Errno{
		syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EHOSTDOWN,
		syscall.ENETDOWN, syscall.ENETRESET, syscall.EADDRNOTAVAIL,
		syscall.ECONNREFUSED, syscall.ENOBUFS, syscall.EAGAIN, syscall.EMSGSIZE,
		syscall.EPERM, syscall.EINVAL, syscall.EPIPE, syscall.EBADF,
	}
	for _, en := range errnos {
		wrapped := &net.OpError{Op: "write", Net: "udp", Err: &os.SyscallError{Syscall: "write", Err: en}}
		if isNetworkChangeUDPError(wrapped) && !isTransientUDPError(wrapped) {
			t.Fatalf("invariant violated: network-change error %v is not classified as transient", en)
		}
	}
	for _, en := range []syscall.Errno{syscall.EHOSTDOWN, syscall.ENETRESET} {
		wrapped := &net.OpError{Op: "write", Net: "udp", Err: &os.SyscallError{Syscall: "write", Err: en}}
		if !isNetworkChangeUDPError(wrapped) || !isTransientUDPError(wrapped) {
			t.Fatalf("expected %v classified as both network-change and transient", en)
		}
	}
	msgSizeErr := &net.OpError{Op: "write", Net: "udp", Err: &os.SyscallError{Syscall: "write", Err: syscall.EMSGSIZE}}
	if isNetworkChangeUDPError(msgSizeErr) || !isTransientUDPError(msgSizeErr) {
		t.Fatalf("expected EMSGSIZE classified as transient-only, got netChange=%v transient=%v",
			isNetworkChangeUDPError(msgSizeErr), isTransientUDPError(msgSizeErr))
	}
	if isNetworkChangeUDPError(errors.New("plain error")) || isTransientUDPError(errors.New("plain error")) {
		t.Fatalf("plain non-syscall error misclassified as UDP transient/network error")
	}

	// Property 2: resolveUDPPinEndpoint rejects unspecified, multicast, zero-port, zone-scoped, and control-char inputs
	invalidEndpoints := []string{
		"", "0.0.0.0:51820", "[::]:51820", "224.0.0.1:51820", "[ff02::1]:51820",
		"198.51.100.1:0", "198.51.100.1:65536", "[fe80::1%en0]:51820",
		"198.51.100.1:51820\n", "-oEvil:51820",
	}
	for _, raw := range invalidEndpoints {
		if _, err := resolveUDPPinEndpoint(raw); err == nil {
			t.Fatalf("invalid udp-pin endpoint %q unexpectedly accepted", raw)
		}
	}

	// Valid IPv4/IPv6 literal endpoints always parse cleanly with exact port preserved
	for i := 0; i < 150; i++ {
		port := 1 + rng.Intn(65535)
		var raw string
		if rng.Intn(2) == 0 {
			a := 1 + rng.Intn(222)
			raw = fmt.Sprintf("%d.%d.%d.%d:%d", a, rng.Intn(256), rng.Intn(256), 1+rng.Intn(254), port)
		} else {
			raw = fmt.Sprintf("[2001:db8:%x::%x]:%d", rng.Intn(0xffff), 1+rng.Intn(0xfffe), port)
		}
		addr, err := resolveUDPPinEndpoint(raw)
		if err != nil {
			t.Fatalf("valid literal endpoint %q rejected: %v", raw, err)
		}
		if addr.Port != port {
			t.Fatalf("endpoint %q port = %d, want %d", raw, addr.Port, port)
		}
	}
}

func TestPropertySystemProxyClearSkipsArbitraryDeletedServices(t *testing.T) {
	rng := rand.New(rand.NewSource(0xde1e7e))
	for trial := 0; trial < 40; trial++ {
		numSvcs := 1 + rng.Intn(4)
		order := make([]string, 0, numSvcs)
		initial := make(map[string]macServiceProxyState, numSvcs)
		for i := 0; i < numSvcs; i++ {
			name := fmt.Sprintf("Svc-%d", i)
			order = append(order, name)
			var st macServiceProxyState
			if rng.Intn(2) == 0 {
				ep := macProxyEndpoint{Enabled: true, Server: "127.0.0.1", Port: 7890}
				st.Web, st.SecureWeb, st.SOCKS = ep, ep, ep
				st.BypassDomains = []string{"127.0.0.1", "localhost"}
			}
			initial[name] = st
		}

		fakeNet := newFakeNetworkSetup(initial, order)
		dir := shortTempDir(t, "ygdel-")
		snapPath := filepath.Join(dir, "proxy-snapshot.json")
		ctx, cancel := context.WithCancel(context.Background())
		deleted := make(map[string]bool)
		srv := newHelperServer(ctx, helperOptions{
			SocketPath:        filepath.Join(dir, "helper.sock"),
			ProxySnapshotPath: snapPath,
			LoopbackPortAlive: func(port int) bool { return port == 7890 },
			FlushDNSCache:     func() {},
			RunNetworkSetup: func(args ...string) ([]byte, error) {
				if len(args) > 1 && deleted[args[1]] {
					return nil, fmt.Errorf("deleted service %s queried", args[1])
				}
				return fakeNet.run(args...)
			},
		})
		if err := srv.setSystemProxy(17894, 17895, peerCredentials{}); err != nil {
			cancel()
			t.Fatalf("trial %d: setSystemProxy failed: %v", trial, err)
		}

		// Delete a random non-empty subset of services before clearing.
		kept := make([]string, 0, numSvcs)
		for _, name := range order {
			if rng.Intn(2) == 0 {
				deleted[name] = true
			} else {
				kept = append(kept, name)
			}
		}
		if len(deleted) == 0 {
			deleted[order[0]] = true
			kept = order[1:]
		}
		fakeNet.mu.Lock()
		fakeNet.order = kept
		for name := range deleted {
			delete(fakeNet.services, name)
		}
		fakeNet.mu.Unlock()

		if err := srv.clearSystemProxy(); err != nil {
			cancel()
			t.Fatalf("trial %d: clearSystemProxy failed with deleted services %v: %v", trial, deleted, err)
		}
		cancel()

		if _, err := os.Stat(snapPath); !os.IsNotExist(err) {
			t.Fatalf("trial %d: snapshot not removed after clear, err=%v", trial, err)
		}
		for _, name := range kept {
			assertProxyStateRestored(t, fmt.Sprintf("trial %d svc %s", trial, name), fakeNet.state(name), initial[name])
		}
	}
}
