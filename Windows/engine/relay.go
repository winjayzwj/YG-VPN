package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"

	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type relayConfig struct {
	Host           string `json:"host"`
	User           string `json:"user"`
	Port           int    `json:"port,omitempty"`
	IdentityFile   string `json:"identityFile"`
	KnownHostsFile string `json:"knownHostsFile"`
}

const (
	relayMaxDatagram      = 65507                   // IPv4 UDP payload limit
	relayReady            = "YG-WG-RELAY/1 READY\n" // stderr only
	defaultRelaySSHPort   = 22
	defaultRelayStartWait = 30 * time.Second
)

var (
	relayUserPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

type relayPeer struct {
	addr netip.AddrPort
}

func validateRelayUserPort(user string, port int, defaultPort bool) (int, error) {
	if len(user) == 0 || len(user) > 64 || strings.HasPrefix(user, "-") ||
		user == "." || user == ".." || !relayUserPattern.MatchString(user) {
		return 0, errors.New("invalid SSH relay user")
	}
	if port == 0 && defaultPort {
		port = defaultRelaySSHPort
	}
	if (defaultPort && (port < 1 || port > 65535)) || (!defaultPort && (port < 0 || port > 65535)) {
		return 0, errors.New("invalid SSH relay port")
	}
	return port, nil
}

func escapeSSHConfigPath(path string) string {
	// OpenSSH expands % tokens inside ssh_config options even when quoted.
	return strings.ReplaceAll(filepath.ToSlash(path), "%", "%%")
}

func validateRelayConfig(cfg relayConfig) (host string, port int, err error) {
	host, err = validateRelayHost(cfg.Host)
	if err != nil {
		return "", 0, err
	}
	port, err = validateRelayUserPort(cfg.User, cfg.Port, true)
	if err != nil {
		return "", 0, err
	}
	for _, path := range []string{cfg.IdentityFile, cfg.KnownHostsFile} {
		slash := filepath.ToSlash(path)
		if !filepath.IsAbs(path) || strings.ContainsAny(path, "\x00\r\n\"'~$") || strings.HasPrefix(slash, "//") || hasControlChars(path) || slices.Contains(strings.Split(slash, "/"), "..") {
			return "", 0, errors.New("invalid SSH relay file path")
		}
	}
	return host, port, nil
}

func validateRelayHost(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > 253 || strings.HasPrefix(raw, "-") || hasControlChars(raw) {
		return "", errors.New("invalid SSH relay host")
	}
	if strings.ContainsAny(raw, " \t\"'\\/@%$,;()[]{}") {
		return "", errors.New("invalid SSH relay host")
	}
	if ip, err := netip.ParseAddr(raw); err == nil {
		if ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return "", errors.New("invalid SSH relay IP host")
		}
		return ip.Unmap().String(), nil
	}
	if !isValidRelayHostname(raw) {
		return "", errors.New("invalid SSH relay hostname")
	}
	return raw, nil
}

func isValidRelayHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	// Require at least one letter in the last label so malformed numeric strings
	// such as "999.999.999.999" are not accepted as hostnames.
	last := labels[len(labels)-1]
	for i := 0; i < len(last); i++ {
		c := last[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func setupRelay(ctx context.Context, cfg relayConfig) (endpoint string, done <-chan struct{}, stop func(), err error) {
	host, port, err := validateRelayConfig(cfg)
	if err != nil {
		return "", nil, nil, err
	}
	ssh, err := sshBinary()
	if err != nil {
		return "", nil, nil, err
	}
	args := []string{"-F", os.DevNull, "-T", "-a", "-x", "-e", "none",
		"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
		"-o", "PreferredAuthentications=publickey", "-o", "StrictHostKeyChecking=yes",
		"-o", `IdentityFile="` + escapeSSHConfigPath(cfg.IdentityFile) + `"`, "-o", `UserKnownHostsFile="` + escapeSSHConfigPath(cfg.KnownHostsFile) + `"`,
		"-o", "GlobalKnownHostsFile=" + os.DevNull, "-o", "UpdateHostKeys=no",
		"-o", "ClearAllForwardings=yes", "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
		"-o", "ControlPath=none", "-o", "LogLevel=QUIET", "-o", "ConnectTimeout=8",
		"-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2",
		"-p", strconv.Itoa(port), "-l", cfg.User, "--", host}
	session, cancel := context.WithCancel(ctx)

	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		cancel()
		return "", nil, nil, err
	}
	pipes, proc, err := relayStartSSH(ssh, args)
	if err != nil {
		cancel()
		udp.Close()
		return "", nil, nil, err
	}

	ready, finished := make(chan struct{}), make(chan struct{})
	var peer atomic.Pointer[relayPeer]
	var workers sync.WaitGroup
	workers.Add(4)
	go func() {
		defer workers.Done()
		defer cancel()
		relayUpload(udp, pipes[0], &peer)
	}()
	go func() {
		defer workers.Done()
		defer cancel()
		relayDownload(pipes[1], udp, &peer)
	}()
	go func() {
		defer workers.Done()
		defer cancel()
		var buf [len(relayReady)]byte
		if _, err := io.ReadFull(pipes[2], buf[:]); err == nil && string(buf[:]) == relayReady {
			close(ready)
			_, _ = io.Copy(io.Discard, pipes[2])
		}
	}()
	go func() {
		defer workers.Done()
		<-session.Done()
		proc.stop()
		udp.Close()
		for _, pipe := range pipes {
			pipe.Close()
		}
	}()
	go func() {
		<-proc.done
		cancel()
		workers.Wait()
		close(finished)
	}()
	stop = func() { cancel(); <-finished }
	timer := time.NewTimer(defaultRelayStartWait)
	defer timer.Stop()
	select {
	case <-ready:
		if session.Err() == nil {
			return udp.LocalAddr().String(), finished, stop, nil
		}
	case <-session.Done():
	case <-timer.C:
		stop()
		return "", nil, nil, errors.New("SSH relay startup timed out")
	}
	stop()
	if ctx.Err() != nil {
		return "", nil, nil, ctx.Err()
	}
	return "", nil, nil, errors.New("SSH relay authentication or remote startup failed")
}

// The pumps own their pipe ends independently of Wait. Close the parent's
// copies of the child ends immediately after Start so EOF is visible.
func relayStartSSH(ssh string, args []string) (parent [3]*os.File, proc *child, err error) {
	var ends [3]*os.File
	defer func() {
		for _, f := range ends {
			if f != nil {
				f.Close()
			}
		}
		if err != nil {
			for _, f := range parent {
				if f != nil {
					f.Close()
				}
			}
		}
	}()
	for i := range ends {
		r, w, e := os.Pipe()
		if e != nil {
			return parent, nil, e
		}
		parent[i], ends[i] = r, w
		if i == 0 {
			parent[i], ends[i] = w, r
		}
	}
	proc, err = startChild(ssh, args, ends)
	return
}

func isWireGuardInitiation(pkt []byte) bool {
	return len(pkt) == 148 && binary.LittleEndian.Uint32(pkt[:4]) == 1
}

func relayUpload(udp *net.UDPConn, dst io.Writer, peer *atomic.Pointer[relayPeer]) {
	buf := make([]byte, 2+relayMaxDatagram+1)
	local := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	var pinned netip.AddrPort
	for {
		n, from, err := udp.ReadFromUDPAddrPort(buf[2:])
		if err != nil {
			return
		}
		if n == 0 || n > relayMaxDatagram || from.Addr() != local.Addr() || from == local {
			continue
		}
		isInit := isWireGuardInitiation(buf[2 : 2+n])
		if from != pinned {
			if !isInit {
				continue
			}
			pinned = from
			peer.Store(&relayPeer{addr: from})
		}
		binary.BigEndian.PutUint16(buf, uint16(n))
		if _, err := dst.Write(buf[:2+n]); err != nil {
			return
		}
	}
}

func relayDownload(src io.Reader, udp *net.UDPConn, peer *atomic.Pointer[relayPeer]) {
	var header [2]byte
	buf := make([]byte, relayMaxDatagram)
	for {
		if _, err := io.ReadFull(src, header[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(header[:]))
		if n == 0 || n > len(buf) {
			return
		}
		if _, err := io.ReadFull(src, buf[:n]); err != nil {
			return
		}
		if pinned := peer.Load(); pinned != nil {
			if _, err := udp.WriteToUDPAddrPort(buf[:n], pinned.addr); err != nil {
				return
			}
		}
	}
}
