package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestValidateRelayConfig(t *testing.T) {
	validBase := relayConfig{
		Host:           "172.237.6.124",
		User:           "ygwgrelay",
		IdentityFile:   "/Users/winjay/Library/Application Support/YG VPN/Relay/Japan01/id_ed25519",
		KnownHostsFile: "/Users/winjay/Library/Application Support/YG VPN/Relay/Japan01/known_hosts",
	}

	goodCases := []struct {
		name     string
		cfg      relayConfig
		wantHost string
		wantPort int
	}{
		{
			name:     "ipv4 default port",
			cfg:      validBase,
			wantHost: "172.237.6.124",
			wantPort: 22,
		},
		{
			name: "ipv6 custom port and generic user",
			cfg: relayConfig{
				Host:           "2600:3c18::2000:c6ff:fe03:d12c",
				User:           "relay_node-01.ops",
				Port:           2222,
				IdentityFile:   validBase.IdentityFile,
				KnownHostsFile: validBase.KnownHostsFile,
			},
			wantHost: "2600:3c18::2000:c6ff:fe03:d12c",
			wantPort: 2222,
		},
		{
			name: "hostname custom port",
			cfg: relayConfig{
				Host:           "sg-01.relay.example.com",
				User:           "vpnrelay",
				Port:           443,
				IdentityFile:   validBase.IdentityFile,
				KnownHostsFile: validBase.KnownHostsFile,
			},
			wantHost: "sg-01.relay.example.com",
			wantPort: 443,
		},
	}

	for _, tc := range goodCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			host, port, err := validateRelayConfig(tc.cfg)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if host != tc.wantHost || port != tc.wantPort {
				t.Fatalf("got (%q, %d), want (%q, %d)", host, port, tc.wantHost, tc.wantPort)
			}
		})
	}

	badCases := []struct {
		name string
		mut  func(*relayConfig)
	}{
		{"empty host", func(c *relayConfig) { c.Host = "" }},
		{"dash host injection", func(c *relayConfig) { c.Host = "-oProxyCommand=id" }},
		{"host with space", func(c *relayConfig) { c.Host = "1.2.3.4 -v" }},
		{"host with newline", func(c *relayConfig) { c.Host = "example.com\nid" }},
		{"host with quote", func(c *relayConfig) { c.Host = `example.com"` }},
		{"host numeric invalid ip", func(c *relayConfig) { c.Host = "999.999.999.999" }},
		{"host ipv6 with zone", func(c *relayConfig) { c.Host = "fe80::1%en0" }},
		{"host unspecified ip", func(c *relayConfig) { c.Host = "0.0.0.0" }},
		{"host multicast ip", func(c *relayConfig) { c.Host = "224.0.0.1" }},
		{"host leading dot", func(c *relayConfig) { c.Host = ".example.com" }},
		{"host trailing dot", func(c *relayConfig) { c.Host = "example.com." }},
		{"host label starts with dash", func(c *relayConfig) { c.Host = "-a.example.com" }},
		{"empty user", func(c *relayConfig) { c.User = "" }},
		{"dash user", func(c *relayConfig) { c.User = "-admin" }},
		{"user with space", func(c *relayConfig) { c.User = "a b" }},
		{"user with semicolon", func(c *relayConfig) { c.User = "user;id" }},
		{"user dotdot", func(c *relayConfig) { c.User = ".." }},
		{"port negative", func(c *relayConfig) { c.Port = -1 }},
		{"port too large", func(c *relayConfig) { c.Port = 65536 }},
		{"relative identity", func(c *relayConfig) { c.IdentityFile = "id_ed25519" }},
		{"identity with quote", func(c *relayConfig) { c.IdentityFile = `/tmp/a"b` }},
		{"identity with percent", func(c *relayConfig) { c.IdentityFile = "/tmp/%h/id" }},
		{"identity with dollar", func(c *relayConfig) { c.IdentityFile = "/tmp/$HOME/id" }},
		{"identity with newline", func(c *relayConfig) { c.IdentityFile = "/tmp/a\nb" }},
		{"relative known_hosts", func(c *relayConfig) { c.KnownHostsFile = "known_hosts" }},
		{"known_hosts with backslash", func(c *relayConfig) { c.KnownHostsFile = `/tmp/a\b` }},
	}

	for _, tc := range badCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			cfg := validBase
			tc.mut(&cfg)
			if _, _, err := validateRelayConfig(cfg); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func allocFreeUDPPort(t *testing.T, network, ip string) int {
	t.Helper()
	conn, err := net.ListenUDP(network, &net.UDPAddr{IP: net.ParseIP(ip), Port: 0})
	if err != nil {
		t.Fatalf("allocFreeUDPPort(%s): %v", network, err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	conn.Close()
	return port
}

func makeWGInitiationPacket(tag byte) []byte {
	pkt := make([]byte, 148)
	binary.LittleEndian.PutUint32(pkt[:4], 1)
	pkt[4] = tag
	return pkt
}

func TestRelayBridgeUDPPinIPv4AndIPv6(t *testing.T) {
	cases := []struct {
		name     string
		network  string
		remoteIP string
		bindIP   string
	}{
		{"ipv4", "udp4", "127.0.0.1", "0.0.0.0"},
		{"ipv6", "udp6", "::1", "::"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			remoteEcho, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: net.ParseIP(tc.remoteIP), Port: 0})
			if err != nil {
				t.Skipf("%s loopback unavailable: %v", tc.name, err)
			}
			defer remoteEcho.Close()

			listenPort := allocFreeUDPPort(t, tc.network, tc.bindIP)
			remoteAddr := remoteEcho.LocalAddr().(*net.UDPAddr)
			remoteEndpoint := net.JoinHostPort(tc.remoteIP, strconv.Itoa(remoteAddr.Port))

			type seenPkt struct {
				srcPort int
				payload []byte
			}
			seenCh := make(chan seenPkt, 8)
			go func() {
				buf := make([]byte, 4096)
				for {
					n, from, err := remoteEcho.ReadFromUDP(buf)
					if err != nil {
						return
					}
					cp := append([]byte(nil), buf[:n]...)
					seenCh <- seenPkt{srcPort: from.Port, payload: cp}
					reply := append([]byte("ECHO:"), cp...)
					_, _ = remoteEcho.WriteToUDP(reply, from)
				}
			}()

			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			errCh := make(chan error, 1)
			go func() {
				errCh <- runRelayBridge(ctx, inR, outW)
				outW.Close()
			}()

			cfgJSON, _ := json.Marshal(map[string]any{
				"mode":           "udp-pin",
				"remoteEndpoint": remoteEndpoint,
				"listenPort":     listenPort,
			})
			if _, err := inW.Write(append(cfgJSON, '\n')); err != nil {
				t.Fatalf("write config: %v", err)
			}

			readyLine, err := bufio.NewReader(outR).ReadString('\n')
			if err != nil {
				t.Fatalf("read ready line: %v", err)
			}
			var ready relayBridgeReady
			if err := json.Unmarshal([]byte(readyLine), &ready); err != nil {
				t.Fatalf("unmarshal ready: %v (%q)", err, readyLine)
			}
			if ready.Type != "ready" {
				t.Fatalf("expected ready type, got %+v", ready)
			}
			bridgeAP, err := netip.ParseAddrPort(ready.Endpoint)
			if err != nil || !bridgeAP.Addr().IsLoopback() || bridgeAP.Port() == 0 {
				t.Fatalf("invalid ready endpoint: %q", ready.Endpoint)
			}

			// 1. First client sends a datagram and verifies pinned source port + echo back.
			client1, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, net.UDPAddrFromAddrPort(bridgeAP))
			if err != nil {
				t.Fatalf("dial client1: %v", err)
			}
			defer client1.Close()

			msg1 := []byte("hello-udp-pin")
			if _, err := client1.Write(msg1); err != nil {
				t.Fatalf("client1 write: %v", err)
			}
			select {
			case pkt := <-seenCh:
				if pkt.srcPort != listenPort {
					t.Fatalf("remote saw source port %d, want pinned %d", pkt.srcPort, listenPort)
				}
				if !bytes.Equal(pkt.payload, msg1) {
					t.Fatalf("remote saw payload %q, want %q", pkt.payload, msg1)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for remote packet")
			}

			_ = client1.SetReadDeadline(time.Now().Add(2 * time.Second))
			resp := make([]byte, 4096)
			n, err := client1.Read(resp)
			if err != nil {
				t.Fatalf("client1 read: %v", err)
			}
			if string(resp[:n]) != "ECHO:hello-udp-pin" {
				t.Fatalf("unexpected reply: %q", resp[:n])
			}

			// 2. Unrelated local client sending non-WG packet should be ignored.
			intruder, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, net.UDPAddrFromAddrPort(bridgeAP))
			if err != nil {
				t.Fatalf("dial intruder: %v", err)
			}
			defer intruder.Close()
			_, _ = intruder.Write([]byte("rogue-packet"))
			select {
			case pkt := <-seenCh:
				t.Fatalf("rogue packet should not be forwarded, got %q", pkt.payload)
			case <-time.After(150 * time.Millisecond):
			}

			// 3. New local client sending a valid 148-byte WireGuard type-1 initiation re-binds cleanly.
			client2, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, net.UDPAddrFromAddrPort(bridgeAP))
			if err != nil {
				t.Fatalf("dial client2: %v", err)
			}
			defer client2.Close()

			wgInit := makeWGInitiationPacket(0x42)
			if _, err := client2.Write(wgInit); err != nil {
				t.Fatalf("client2 write: %v", err)
			}
			select {
			case pkt := <-seenCh:
				if pkt.srcPort != listenPort {
					t.Fatalf("rebound packet source port %d, want %d", pkt.srcPort, listenPort)
				}
				if !bytes.Equal(pkt.payload, wgInit) {
					t.Fatalf("rebound wgInit payload mismatch")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for rebound wgInit")
			}
			_ = client2.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err = client2.Read(resp)
			if err != nil {
				t.Fatalf("client2 read: %v", err)
			}
			if !bytes.Equal(resp[:n], append([]byte("ECHO:"), wgInit...)) {
				t.Fatalf("unexpected rebound reply length %d", n)
			}

			// 4. Closing stdin cleanly tears down the bridge and releases listenPort.
			inW.Close()
			select {
			case err := <-errCh:
				if err != nil {
					t.Fatalf("runRelayBridge returned error on EOF: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for relay-bridge shutdown")
			}

			rebind, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: net.ParseIP(tc.bindIP), Port: listenPort})
			if err != nil {
				t.Fatalf("listenPort %d not released after shutdown: %v", listenPort, err)
			}
			rebind.Close()
		})
	}
}

func TestRelayBridgeSSHModeWithMockSSH(t *testing.T) {
	tmp := t.TempDir()
	argsFile := filepath.Join(tmp, "ssh-args.txt")
	mockSSH := filepath.Join(tmp, "mock-ssh.sh")
	script := `#!/bin/sh
printf '%s\n' "$@" > ` + strconv.Quote(argsFile) + `
exec /usr/bin/python3 -u -c '
import struct, sys
sys.stderr.write("YG-WG-RELAY/1 READY\n")
sys.stderr.flush()
stdin = sys.stdin.buffer
stdout = sys.stdout.buffer
while True:
    hdr = stdin.read(2)
    if len(hdr) < 2:
        break
    n = struct.unpack(">H", hdr)[0]
    body = stdin.read(n)
    if len(body) < n:
        break
    resp = b"OK:" + body
    stdout.write(struct.pack(">H", len(resp)) + resp)
    stdout.flush()
'
`
	if err := os.WriteFile(mockSSH, []byte(script), 0o755); err != nil {
		t.Fatalf("write mock ssh: %v", err)
	}
	origSSH := relaySSHBinary
	relaySSHBinary = mockSSH
	t.Cleanup(func() { relaySSHBinary = origSSH })

	idFile := filepath.Join(tmp, "id_ed25519")
	khFile := filepath.Join(tmp, "known_hosts")
	_ = os.WriteFile(idFile, []byte("dummy"), 0o600)
	_ = os.WriteFile(khFile, []byte("dummy"), 0o600)

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runRelayBridge(ctx, inR, outW)
		outW.Close()
	}()

	// Omit "mode" to verify default is "ssh", and pass custom port + generic host/user.
	cfgJSON, _ := json.Marshal(map[string]any{
		"host":           "relay-us.example.net",
		"user":           "custom_relay",
		"port":           2222,
		"identityFile":   idFile,
		"knownHostsFile": khFile,
	})
	if _, err := inW.Write(append(cfgJSON, '\n')); err != nil {
		t.Fatalf("write config: %v", err)
	}

	readyLine, err := bufio.NewReader(outR).ReadString('\n')
	if err != nil {
		t.Fatalf("read ready line: %v", err)
	}
	var ready relayBridgeReady
	if err := json.Unmarshal([]byte(readyLine), &ready); err != nil {
		t.Fatalf("unmarshal ready: %v (%q)", err, readyLine)
	}
	if ready.Type != "ready" {
		t.Fatalf("unexpected ready message: %+v", ready)
	}

	// Verify SSH args include custom port, user, and "--" option terminator before host.
	rawArgs, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read recorded ssh args: %v", err)
	}
	argsList := strings.Split(strings.TrimSpace(string(rawArgs)), "\n")
	joined := strings.Join(argsList, " ")
	for _, want := range []string{"-p 2222", "-l custom_relay", "-- relay-us.example.net"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("ssh args missing %q: %s", want, joined)
		}
	}

	// Simulate an external mihomo WireGuard socket sending a 148-byte type-1 initiation packet.
	bridgeAP := netip.MustParseAddrPort(ready.Endpoint)
	wgClient, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, net.UDPAddrFromAddrPort(bridgeAP))
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	defer wgClient.Close()

	initPkt := makeWGInitiationPacket(0x7a)
	if _, err := wgClient.Write(initPkt); err != nil {
		t.Fatalf("write wg init: %v", err)
	}
	_ = wgClient.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	n, err := wgClient.Read(buf)
	if err != nil {
		t.Fatalf("read wg init echo: %v", err)
	}
	if !bytes.Equal(buf[:n], append([]byte("OK:"), initPkt...)) {
		t.Fatalf("unexpected ssh relay response: got %d bytes", n)
	}

	// Follow-up data packet on the pinned socket also relays cleanly.
	dataPkt := []byte("wireguard-transport-data")
	if _, err := wgClient.Write(dataPkt); err != nil {
		t.Fatalf("write data pkt: %v", err)
	}
	_ = wgClient.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = wgClient.Read(buf)
	if err != nil {
		t.Fatalf("read data echo: %v", err)
	}
	if string(buf[:n]) != "OK:wireguard-transport-data" {
		t.Fatalf("unexpected data reply: %q", buf[:n])
	}

	// Send stop message and verify clean exit.
	if _, err := inW.Write([]byte(`{"type":"stop"}` + "\n")); err != nil {
		t.Fatalf("write stop: %v", err)
	}
	inW.Close()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected nil error on stop, got: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ssh relay-bridge exit")
	}
}

func TestRelayBridgeInvalidConfigs(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"empty stdin", ""},
		{"invalid json", "{not-json\n"},
		{"unknown mode", `{"mode":"magic"}` + "\n"},
		{"udp-pin bad port", `{"mode":"udp-pin","remoteEndpoint":"127.0.0.1:51820","listenPort":0}` + "\n"},
		{"udp-pin bad endpoint", `{"mode":"udp-pin","remoteEndpoint":"-evil:51820","listenPort":55000}` + "\n"},
		{"ssh bad host", `{"mode":"ssh","host":"-oProxyCommand=id","user":"u","identityFile":"/a","knownHostsFile":"/b"}` + "\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := runRelayBridge(context.Background(), io.NopCloser(strings.NewReader(tc.input)), &out)
			if err == nil {
				t.Fatalf("expected error for %s, got nil (stdout=%q)", tc.name, out.String())
			}
		})
	}
}
