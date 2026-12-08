package platform

import (
	"fmt"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	mathrand "math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInstalledCoreTransportSwitch(t *testing.T) {
	probe := os.Getenv("YG_CI_PROBE")
	core := os.Getenv("YG_INSTALLED_CORE")
	if probe == "" || core == "" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("disposable Windows VM only")
	}
	work := t.TempDir()
	state := filepath.Join(work, "port")
	fixture := exec.Command(probe, "serve", state)
	if e := fixture.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { fixture.Process.Kill(); fixture.Wait() }()
	var remotePort []byte
	for i := 0; i < 50; i++ {
		remotePort, _ = os.ReadFile(state)
		if len(remotePort) > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(remotePort) == 0 {
		t.Fatal("fixture didn't start")
	}
	var mixed int
	key, _, e := registry.CreateKey(registry.CURRENT_USER, `Software\YG VPN\CI-Transport`, registry.ALL_ACCESS)
	if e != nil {
		t.Fatal(e)
	}
	defer key.Close()
	wp := winProxy{key: key, owner: "ci-data"}
	before, e := wp.snapshot()
	if e != nil {
		t.Fatal(e)
	}
	defer func() { wp.set(before); wp.refresh() }()
	var child *tunCore
	defer func() {
		if child != nil {
			child.close()
		}
	}()
	run := func(tun bool) {
		dir := filepath.Join(work, fmt.Sprint(tun))
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		var tcp *net.TCPListener
		var udp *net.UDPConn
		for attempt := 0; attempt < 16; attempt++ {
			preferred := mixed
			if mixed == 0 && attempt > 0 {
				preferred = 1024 + mathrand.IntN(65536-1024)
			}
			addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: preferred}
			tcp, e = net.ListenTCP("tcp4", addr)
			if e != nil {
				if mixed == 0 {
					continue
				}
				t.Fatal("reserve TCP", e)
			}
			port := tcp.Addr().(*net.TCPAddr).Port
			udp, e = net.ListenUDP("udp4", &net.UDPAddr{IP: addr.IP, Port: port})
			if e == nil {
				mixed = port
				break
			}
			tcp.Close()
			if mixed != 0 {
				t.Fatal("reserve configured UDP", e)
			}
		}
		if udp == nil {
			t.Fatal("no free TCP/UDP pair")
		}
		defer tcp.Close()
		defer udp.Close()
		cfg := fmt.Sprintf("mixed-port: %d\nmode: rule\nipv6: false\nallow-lan: false\ndns:\n  enable: false\ntun:\n  enable: %t\n  device: 'YG VPN TUN'\n  stack: mixed\n  auto-route: true\n  auto-detect-interface: true\n  route-address: [198.51.100.77/32]\nproxies:\n  - {name: fixture, type: http, server: 127.0.0.1, port: %s}\nrules:\n  - MATCH,fixture\n", mixed, tun, remotePort)
		config := filepath.Join(dir, "config.yml")
		if e := os.WriteFile(config, []byte(cfg), 0600); e != nil {
			t.Fatal(e)
		}
		tcp.Close()
		udp.Close()
		child, e = launchTUNCore(core, dir, config)
		if e != nil {
			t.Fatal(e)
		}
		start := time.Now()
		listened, iface := false, false
		for i := 0; i < 440; i++ {
			if e := child.alive(); e != nil {
				t.Fatal(e)
			}
			c, e := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", mixed), 100*time.Millisecond)
			if e == nil {
				c.Close()
				if !listened {
					t.Logf("tun=%t mixed port ready %.3fs", tun, time.Since(start).Seconds())
					listened = true
				}
				_, markerErr := os.Stat(filepath.Join(dir, MihomoReadyFile))
				if markerErr == nil && (!tun || tunReady(dir) == nil) {
					var idx uint32
					if tun {
						e := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: [4]byte{198, 51, 100, 77}}, &idx)
						nic, _ := net.InterfaceByName(tunDevice)
						a, _ := nic.Addrs()
						t.Logf("READY candidate targetRoute=%d tun=%d addrs=%v queryErr=%v", idx, nic.Index, a, e)
					}
					t.Logf("tun=%t READY %.3fs", tun, time.Since(start).Seconds())
					if time.Since(start) > 10*time.Second {
						t.Log("exceeded the old 10s combined check")
					}
					return
				}
			}
			if nic, err := net.InterfaceByName(tunDevice); err == nil && !iface {
				a, _ := nic.Addrs()
				t.Logf("tun=%t interface appeared %.3fs flags=%s addrs=%v", tun, time.Since(start).Seconds(), nic.Flags, a)
				iface = true
			}
			if i == 99 || i == 439 {
				rows, _ := exec.Command("netstat", "-ano", "-p", "udp").Output()
				for _, row := range strings.Split(string(rows), "\n") {
					if strings.Contains(row, fmt.Sprintf(":%d ", mixed)) {
						t.Logf("UDP ENDPOINT %s", row)
					}
				}
				rows, _ = exec.Command("netstat", "-ano", "-p", "tcp").Output()
				for _, row := range strings.Split(string(rows), "\n") {
					if strings.Contains(row, fmt.Sprintf(":%d ", mixed)) {
						t.Logf("TCP ENDPOINT %s", row)
					}
				}
				b, _ := os.ReadFile(filepath.Join(dir, "fixture-core.log"))
				t.Logf("budget: tun=%t mixedReady=%t ifaceSeen=%t logs=%s", tun, listened, iface, string(b))
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("core failed to expose expected interface or listener")
	}
	check := func(stage string) {
		output, e := exec.Command(probe, stage).CombinedOutput()
		if e != nil {
			nics, _ := net.Interfaces()
			content, _ := os.ReadFile(filepath.Join(work, "true", "fixture-core.log"))
			t.Fatalf("%s: %v: %s nics=%v core=%s", stage, e, output, nics, content)
		}
		t.Log(string(output))
	}
	checkWinINetHTTPS(t)
	run(true)
	check("real-wintun")
	child.close()
	child = nil
	for i := 0; i < 60 && tunActive(); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if tunActive() {
		t.Fatal("Wintun adapter stayed active")
	}
	run(false)
	if e := changeProxy(wp, fmt.Sprintf("127.0.0.1:%d", mixed), mixed); e != nil {
		t.Fatal(e)
	}
	check("wininet-system-proxy-after-wintun")
	child.close()
	child = nil
	if e := changeProxy(wp, ""); e != nil {
		t.Fatal(e)
	}
	checkWinINetHTTPS(t)
}
