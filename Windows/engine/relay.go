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
	"syscall"
	"time"
)

type relayConfig struct {
	Host           string `json:"host"`
	HostKeyAlias   string `json:"hostKeyAlias,omitempty"`
	User           string `json:"user"`
	Port           int    `json:"port,omitempty"`
	IdentityFile   string `json:"identityFile"`
	KnownHostsFile string `json:"knownHostsFile"`
}

const (
	relayMaxDatagram          = 65507                   // IPv4 UDP payload limit
	relayReady                = "YG-WG-RELAY/1 READY\n" // stderr only
	defaultRelaySSHPort       = 22
	defaultRelayStartWait     = 30 * time.Second
	defaultRelayReconnectBase = 1 * time.Second
	defaultRelayReconnectMax  = 8 * time.Second
)

var (
	relayUserPattern      = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	relayResolveSSHBinary = sshBinary
	relayLaunchSSH        = relayStartSSH
)

type relayOptions struct {
	startupTimeout       time.Duration
	reconnectBaseBackoff time.Duration
	reconnectMaxBackoff  time.Duration
}

type relayUDPConn interface {
	LocalAddr() net.Addr
	ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
}

type relayPeer struct {
	addr netip.AddrPort
}

type relayAttemptStdin struct {
	file   *os.File
	cancel context.CancelFunc
}

type relayAttempt struct {
	slot   *relayAttemptStdin
	cancel context.CancelFunc
	ready  <-chan struct{}
	done   <-chan struct{}
}

type relayHandle struct {
	endpoint string
	done     <-chan struct{}
	redial   func()
	stop     func()
}

func (h *relayHandle) Endpoint() string      { return h.endpoint }
func (h *relayHandle) Done() <-chan struct{} { return h.done }
func (h *relayHandle) Redial() {
	if h != nil && h.redial != nil {
		h.redial()
	}
}
func (h *relayHandle) Stop() {
	if h != nil && h.stop != nil {
		h.stop()
	}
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
	if cfg.HostKeyAlias != "" {
		if _, err := validateRelayHost(cfg.HostKeyAlias); err != nil {
			return "", 0, errors.New("invalid SSH relay hostKeyAlias")
		}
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

func relaySSHArgs(cfg relayConfig, host string, port int) []string {
	args := []string{
		"-F", os.DevNull, "-T", "-a", "-x", "-e", "none",
		"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
		"-o", "PreferredAuthentications=publickey", "-o", "StrictHostKeyChecking=yes",
		"-o", `IdentityFile="` + escapeSSHConfigPath(cfg.IdentityFile) + `"`, "-o", `UserKnownHostsFile="` + escapeSSHConfigPath(cfg.KnownHostsFile) + `"`,
		"-o", "GlobalKnownHostsFile=" + os.DevNull, "-o", "UpdateHostKeys=no",
		"-o", "ClearAllForwardings=yes", "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
		"-o", "ControlPath=none", "-o", "LogLevel=QUIET", "-o", "ConnectTimeout=8",
		"-o", "TCPKeepAlive=yes", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3",
	}
	if cfg.HostKeyAlias != "" {
		if alias, err := validateRelayHost(cfg.HostKeyAlias); err == nil && alias != "" && alias != host {
			args = append(args, "-o", "HostKeyAlias="+alias)
		}
	}
	return append(args, "-p", strconv.Itoa(port), "-l", cfg.User, "--", host)
}

func startRelaySSHAttempt(
	parentCtx context.Context,
	ssh string,
	args []string,
	udp relayUDPConn,
	peer *atomic.Pointer[relayPeer],
	activeStdin *atomic.Pointer[relayAttemptStdin],
) (*relayAttempt, error) {
	attemptCtx, attemptCancel := context.WithCancel(parentCtx)
	pipes, proc, err := relayLaunchSSH(ssh, args)
	if err != nil {
		attemptCancel()
		return nil, err
	}

	ready, done := make(chan struct{}), make(chan struct{})
	slot := &relayAttemptStdin{file: pipes[0], cancel: attemptCancel}
	var workers sync.WaitGroup
	workers.Add(3)
	go func() {
		defer workers.Done()
		defer attemptCancel()
		relayDownload(pipes[1], udp, peer)
	}()
	go func() {
		defer workers.Done()
		defer attemptCancel()
		var buf [len(relayReady)]byte
		if _, err := io.ReadFull(pipes[2], buf[:]); err == nil && string(buf[:]) == relayReady {
			close(ready)
			_, _ = io.Copy(io.Discard, pipes[2])
		}
	}()
	go func() {
		defer workers.Done()
		<-attemptCtx.Done()
		proc.stop()
		for _, pipe := range pipes {
			pipe.Close()
		}
	}()
	go func() {
		<-proc.done
		attemptCancel()
		workers.Wait()
		activeStdin.CompareAndSwap(slot, nil)
		close(done)
	}()

	return &relayAttempt{
		slot:   slot,
		cancel: attemptCancel,
		ready:  ready,
		done:   done,
	}, nil
}

func waitRelayAttemptReady(
	session context.Context,
	attempt *relayAttempt,
	timeout time.Duration,
	redialCh <-chan struct{},
) (readyOK bool, redialRequested bool, err error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-attempt.ready:
		if session.Err() == nil {
			return true, false, nil
		}
	case <-redialCh:
		attempt.cancel()
		<-attempt.done
		return false, true, nil
	case <-attempt.done:
	case <-session.Done():
	case <-timer.C:
		attempt.cancel()
		<-attempt.done
		return false, false, errors.New("SSH relay startup timed out")
	}
	attempt.cancel()
	<-attempt.done
	if session.Err() != nil {
		return false, false, session.Err()
	}
	return false, false, errors.New("SSH relay authentication or remote startup failed")
}

func setupRelay(ctx context.Context, cfg relayConfig) (endpoint string, done <-chan struct{}, stop func(), err error) {
	h, err := setupRelayHandle(ctx, cfg, relayOptions{})
	if err != nil {
		return "", nil, nil, err
	}
	return h.Endpoint(), h.Done(), h.Stop, nil
}

func setupRelayHandle(ctx context.Context, cfg relayConfig, opts relayOptions) (*relayHandle, error) {
	host, port, err := validateRelayConfig(cfg)
	if err != nil {
		return nil, err
	}
	ssh, err := relayResolveSSHBinary()
	if err != nil {
		return nil, err
	}
	timeout := opts.startupTimeout
	if timeout <= 0 {
		timeout = defaultRelayStartWait
	}
	baseBackoff := opts.reconnectBaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = defaultRelayReconnectBase
	}
	maxBackoff := opts.reconnectMaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultRelayReconnectMax
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}

	args := relaySSHArgs(cfg, host, port)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}

	session, cancel := context.WithCancel(ctx)
	var peer atomic.Pointer[relayPeer]
	var activeStdin atomic.Pointer[relayAttemptStdin]

	initial, err := startRelaySSHAttempt(session, ssh, args, udp, &peer, &activeStdin)
	if err != nil {
		cancel()
		udp.Close()
		return nil, err
	}
	readyOK, _, readyErr := waitRelayAttemptReady(session, initial, timeout, nil)
	if !readyOK {
		cancel()
		udp.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, readyErr
	}
	activeStdin.Store(initial.slot)

	finished := make(chan struct{})
	redialCh := make(chan struct{}, 1)
	uploadDone := make(chan struct{})

	go func() {
		<-session.Done()
		udp.Close()
	}()

	go func() {
		defer close(uploadDone)
		defer cancel()
		relayUploadWithSink(udp, &peer, func(frame []byte) bool {
			slot := activeStdin.Load()
			if slot == nil {
				return true
			}
			if _, err := slot.file.Write(frame); err != nil {
				activeStdin.CompareAndSwap(slot, nil)
				slot.cancel()
			}
			return true
		})
	}()

	go func() {
		defer func() {
			cancel()
			udp.Close()
			<-uploadDone
			close(finished)
		}()

		cur := initial
		backoff := baseBackoff
		nextBackoff := func(d time.Duration) time.Duration {
			d *= 2
			if d > maxBackoff {
				return maxBackoff
			}
			return d
		}
		sleepBackoff := func(d time.Duration) (stopLoop bool, immediate bool) {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-session.Done():
				return true, false
			case <-redialCh:
				return false, true
			case <-timer.C:
				return false, false
			}
		}

		for {
			if cur != nil {
				select {
				case <-session.Done():
					activeStdin.CompareAndSwap(cur.slot, nil)
					cur.cancel()
					<-cur.done
					return
				case <-redialCh:
					activeStdin.CompareAndSwap(cur.slot, nil)
					cur.cancel()
					<-cur.done
					cur = nil
					backoff = baseBackoff
				case <-cur.done:
					activeStdin.CompareAndSwap(cur.slot, nil)
					cur = nil
					if session.Err() != nil {
						return
					}
					stopLoop, immediate := sleepBackoff(backoff)
					if stopLoop {
						return
					}
					if immediate {
						backoff = baseBackoff
					} else {
						backoff = nextBackoff(backoff)
					}
				}
			}

			if session.Err() != nil {
				return
			}
			// Drain any queued redial signal right before spawning a fresh SSH attempt.
			select {
			case <-redialCh:
			default:
			}

			next, startErr := startRelaySSHAttempt(session, ssh, args, udp, &peer, &activeStdin)
			if startErr == nil {
				ok, redialReq, _ := waitRelayAttemptReady(session, next, timeout, redialCh)
				if ok {
					if session.Err() != nil {
						activeStdin.CompareAndSwap(next.slot, nil)
						next.cancel()
						<-next.done
						return
					}
					activeStdin.Store(next.slot)
					cur = next
					backoff = baseBackoff
					continue
				}
				if session.Err() != nil {
					return
				}
				if redialReq {
					backoff = baseBackoff
					continue
				}
			}
			if session.Err() != nil {
				return
			}
			stopLoop, immediate := sleepBackoff(backoff)
			if stopLoop {
				return
			}
			if immediate {
				backoff = baseBackoff
			} else {
				backoff = nextBackoff(backoff)
			}
		}
	}()

	var stopOnce sync.Once
	return &relayHandle{
		endpoint: udp.LocalAddr().String(),
		done:     finished,
		redial: func() {
			select {
			case redialCh <- struct{}{}:
			default:
			}
		},
		stop: func() {
			stopOnce.Do(func() {
				cancel()
			})
			<-finished
		},
	}, nil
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

func isRelayTransientUDPError(err error) bool {
	if err == nil {
		return false
	}
	if isTransientUDPError(err) ||
		errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.EHOSTDOWN) ||
		errors.Is(err, syscall.EADDRNOTAVAIL) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && uintptr(errno) == 10040 { // WSAEMSGSIZE
		return true
	}
	return false
}

func relayUpload(udp relayUDPConn, dst io.Writer, peer *atomic.Pointer[relayPeer]) {
	relayUploadWithSink(udp, peer, func(frame []byte) bool {
		_, err := dst.Write(frame)
		return err == nil
	})
}

func relayUploadWithSink(udp relayUDPConn, peer *atomic.Pointer[relayPeer], writeFrame func([]byte) bool) {
	buf := make([]byte, 2+relayMaxDatagram+1)
	rawLocal := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	local := netip.AddrPortFrom(rawLocal.Addr().Unmap(), rawLocal.Port())
	var pinned netip.AddrPort
	for {
		n, rawFrom, err := udp.ReadFromUDPAddrPort(buf[2:])
		if err != nil {
			if isRelayTransientUDPError(err) {
				continue
			}
			return
		}
		from := netip.AddrPortFrom(rawFrom.Addr().Unmap(), rawFrom.Port())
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
		if !writeFrame(buf[:2+n]) {
			return
		}
	}
}

func relayDownload(src io.Reader, udp relayUDPConn, peer *atomic.Pointer[relayPeer]) {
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
			target := netip.AddrPortFrom(pinned.addr.Addr().Unmap(), pinned.addr.Port())
			if _, err := udp.WriteToUDPAddrPort(buf[:n], target); err != nil {
				if isRelayTransientUDPError(err) {
					continue
				}
				return
			}
		}
	}
}
