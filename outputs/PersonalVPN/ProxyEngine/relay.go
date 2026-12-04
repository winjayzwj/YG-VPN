package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

type relayConfig struct {
	Host           string `json:"host"`
	User           string `json:"user"`
	Port           int    `json:"port,omitempty"`
	IdentityFile   string `json:"identityFile"`
	KnownHostsFile string `json:"knownHostsFile"`
}

const (
	relayMaxDatagram      = 65507             // IPv4 UDP payload limit
	relayReady            = "YG-WG-RELAY/1 READY\n" // stderr only
	defaultRelaySSHPort   = 22
	defaultRelayStartWait = 30 * time.Second
)

var (
	relayUserPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	relaySSHBinary   = "/usr/bin/ssh"
)

type relayPeer struct {
	addr netip.AddrPort
	fd   int
}

type relayOptions struct {
	pinSameProcess bool
	startupTimeout time.Duration
}

func validateRelayConfig(cfg relayConfig) (host string, port int, err error) {
	host, err = validateRelayHost(cfg.Host)
	if err != nil {
		return "", 0, err
	}
	if len(cfg.User) == 0 || len(cfg.User) > 64 || strings.HasPrefix(cfg.User, "-") ||
		cfg.User == "." || cfg.User == ".." || !relayUserPattern.MatchString(cfg.User) {
		return "", 0, errors.New("invalid SSH relay user")
	}
	port = cfg.Port
	if port == 0 {
		port = defaultRelaySSHPort
	}
	if port < 1 || port > 65535 {
		return "", 0, errors.New("invalid SSH relay port")
	}
	for _, path := range []string{cfg.IdentityFile, cfg.KnownHostsFile} {
		// ssh_config expands environment variables and percent tokens even in quotes.
		if !filepath.IsAbs(path) || strings.ContainsAny(path, "\x00\r\n\"\\%$") || hasControlChars(path) {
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

func setupRelay(ctx context.Context, cfg relayConfig) (endpoint string, stop func(), err error) {
	endpoint, _, stop, err = setupRelayWithOptions(ctx, cfg, relayOptions{pinSameProcess: true})
	return endpoint, stop, err
}

func setupRelayWithOptions(ctx context.Context, cfg relayConfig, opts relayOptions) (endpoint string, done <-chan struct{}, stop func(), err error) {
	host, port, err := validateRelayConfig(cfg)
	if err != nil {
		return "", nil, nil, err
	}
	timeout := opts.startupTimeout
	if timeout <= 0 {
		timeout = defaultRelayStartWait
	}
	session, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(session, relaySSHBinary, "-F", "/dev/null", "-T", "-a", "-x", "-e", "none",
		"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
		"-o", "PreferredAuthentications=publickey", "-o", "StrictHostKeyChecking=yes",
		"-o", `IdentityFile="`+cfg.IdentityFile+`"`, "-o", `UserKnownHostsFile="`+cfg.KnownHostsFile+`"`,
		"-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no",
		"-o", "ClearAllForwardings=yes", "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
		"-o", "ControlPath=none", "-o", "LogLevel=QUIET", "-o", "ConnectTimeout=8",
		"-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2",
		"-p", strconv.Itoa(port), "-l", cfg.User, "--", host)
	cmd.Env = []string{"LC_ALL=C"}

	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		cancel()
		return "", nil, nil, err
	}
	pipes, err := relayStartSSH(cmd)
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
		relayUpload(udp, pipes[0], &peer, opts.pinSameProcess)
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
		udp.Close()
		for _, pipe := range pipes {
			pipe.Close()
		}
	}()
	go func() {
		_ = cmd.Wait()
		cancel()
		workers.Wait()
		if pinned := peer.Load(); pinned != nil && pinned.fd >= 0 {
			unix.Close(pinned.fd)
		}
		close(finished)
	}()
	stop = func() { cancel(); <-finished }
	timer := time.NewTimer(timeout)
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
func relayStartSSH(cmd *exec.Cmd) (parent [3]*os.File, err error) {
	var child [3]*os.File
	for i := range parent {
		r, w, err := os.Pipe()
		if err != nil {
			for _, pipe := range parent[:i] {
				pipe.Close()
			}
			return parent, err
		}
		child[i], parent[i] = w, r
		if i == 0 {
			child[i], parent[i] = r, w
		}
		defer child[i].Close()
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = child[0], child[1], child[2]
	if err := cmd.Start(); err != nil {
		for _, pipe := range parent {
			pipe.Close()
		}
		return parent, err
	}
	return parent, nil
}

// Pin the process-owned WireGuard socket for this session. Holding the duplicate
// prevents another process reclaiming the port even if WireGuard closes first.
func relayPinSocket(port uint16) int {
	dir, err := os.Open("/dev/fd")
	if err != nil {
		return -1
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return -1
	}
	for _, name := range names {
		fd, err := strconv.Atoi(name)
		if err != nil {
			continue
		}
		dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			continue
		}
		addr, _ := unix.Getsockname(dup)
		v4, ok := addr.(*unix.SockaddrInet4)
		if ok && v4.Port == int(port) && (v4.Addr == [4]byte{} || v4.Addr == [4]byte{127, 0, 0, 1}) {
			kind, e1 := unix.GetsockoptInt(dup, unix.SOL_SOCKET, unix.SO_TYPE)
			reusePort, e2 := unix.GetsockoptInt(dup, unix.SOL_SOCKET, unix.SO_REUSEPORT)
			reuseAddr, e3 := unix.GetsockoptInt(dup, unix.SOL_SOCKET, unix.SO_REUSEADDR)
			if e1 == nil && kind == unix.SOCK_DGRAM && e2 == nil && reusePort == 0 && e3 == nil && reuseAddr == 0 {
				return dup
			}
		}
		unix.Close(dup)
	}
	return -1
}

func isWireGuardInitiation(pkt []byte) bool {
	return len(pkt) == 148 && binary.LittleEndian.Uint32(pkt[:4]) == 1
}

func relayUpload(udp *net.UDPConn, dst io.Writer, peer *atomic.Pointer[relayPeer], pinSameProcess bool) {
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
		if !pinned.IsValid() {
			// A new WireGuard initiator starts with a 148-byte type 1 handshake.
			if !isInit {
				continue
			}
			fd := -1
			if pinSameProcess {
				fd = relayPinSocket(from.Port())
				if fd < 0 {
					continue
				}
			}
			pinned = from
			peer.Store(&relayPeer{addr: from, fd: fd})
		} else if from != pinned {
			// When relaying for an external WireGuard process (relay-bridge), allow
			// switching to a fresh initiator socket on loopback after a reload.
			if !pinSameProcess && isInit {
				pinned = from
				peer.Store(&relayPeer{addr: from, fd: -1})
			} else {
				continue
			}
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
