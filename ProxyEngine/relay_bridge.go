package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	udpPinRedialMinInterval     = 500 * time.Millisecond
	udpPinAddrInUseRecoveryBase = 250 * time.Millisecond
	udpPinAddrInUseRecoveryMax  = 1 * time.Second
)

var udpPinAddrInUseRetryDelays = []time.Duration{
	30 * time.Millisecond,
	60 * time.Millisecond,
	100 * time.Millisecond,
}

type relayBridgeConfig struct {
	Mode string `json:"mode"`
	relayConfig
	Relay          *relayConfig `json:"relay,omitempty"`
	RemoteEndpoint string       `json:"remoteEndpoint"`
	ListenPort     int          `json:"listenPort"`
}

type relayBridgeReady struct {
	Type     string `json:"type"`
	Endpoint string `json:"endpoint"`
}

func parseRelayBridgeControlMessage(raw []byte) (string, bool) {
	trimmed := strings.TrimSpace(string(raw))
	switch trimmed {
	case "stop", `"stop"`:
		return "stop", true
	case "redial", `"redial"`:
		return "redial", true
	}
	var msg struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal([]byte(trimmed), &msg); err == nil {
		switch msg.Type {
		case "stop", "redial":
			return msg.Type, true
		}
	}
	return "", false
}

func runRelayBridge(ctx context.Context, input io.ReadCloser, out io.Writer) error {
	defer input.Close()

	var cfg relayBridgeConfig
	configured := make(chan error, 1)
	stdinEnd := make(chan error, 1)
	redialCh := make(chan struct{}, 1)
	go func() {
		sc := bufio.NewScanner(input)
		sc.Buffer(make([]byte, 4096), 1<<20)
		if !sc.Scan() {
			if sc.Err() != nil {
				configured <- errors.New("relay-bridge configuration read failed")
			} else {
				configured <- errors.New("missing relay-bridge configuration")
			}
			return
		}
		line := sc.Bytes()
		err := json.Unmarshal(line, &cfg)
		clear(line)
		if err != nil {
			configured <- errors.New("invalid relay-bridge configuration JSON")
			return
		}
		configured <- nil

		for sc.Scan() {
			raw := sc.Bytes()
			cmdType, ok := parseRelayBridgeControlMessage(raw)
			clear(raw)
			if !ok {
				stdinEnd <- errors.New("unexpected relay-bridge control message")
				return
			}
			switch cmdType {
			case "stop":
				stdinEnd <- nil
				return
			case "redial":
				select {
				case redialCh <- struct{}{}:
				default:
				}
			}
		}
		if sc.Err() != nil {
			stdinEnd <- errors.New("relay-bridge stdin failed")
			return
		}
		stdinEnd <- nil
	}()

	select {
	case <-ctx.Done():
		return nil
	case err := <-configured:
		if err != nil {
			return err
		}
	}

	mode := strings.TrimSpace(cfg.Mode)
	if mode == "" {
		mode = "ssh"
	}

	var (
		endpoint     string
		bridgeDone   <-chan struct{}
		redialBridge func()
		stopBridge   func()
		err          error
	)

	switch mode {
	case "ssh":
		sshCfg := cfg.relayConfig
		if sshCfg.Host == "" && cfg.Relay != nil {
			sshCfg = *cfg.Relay
		}
		endpoint, bridgeDone, redialBridge, stopBridge, err = setupRelayWithControl(ctx, sshCfg, relayOptions{})
		if err != nil {
			return err
		}
	case "udp-pin":
		endpoint, bridgeDone, redialBridge, stopBridge, err = setupUDPPinBridgeWithControl(ctx, cfg.RemoteEndpoint, cfg.ListenPort)
		if err != nil {
			return err
		}
	default:
		return errors.New("unsupported relay-bridge mode")
	}
	defer stopBridge()

	if err := json.NewEncoder(out).Encode(relayBridgeReady{
		Type:     "ready",
		Endpoint: endpoint,
	}); err != nil {
		return err
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-stdinEnd:
			return err
		case <-redialCh:
			if redialBridge != nil {
				redialBridge()
			}
		case <-bridgeDone:
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("relay-bridge backend stopped unexpectedly")
		}
	}
}

func resolveUDPPinEndpoint(raw string) (*net.UDPAddr, error) {
	if len(raw) == 0 || len(raw) > 300 || hasControlChars(raw) {
		return nil, errors.New("invalid udp-pin remoteEndpoint")
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		addr := ap.Addr().Unmap()
		if ap.Port() == 0 || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
			return nil, errors.New("invalid udp-pin remoteEndpoint address or port")
		}
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, ap.Port())), nil
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return nil, errors.New("invalid udp-pin remoteEndpoint format")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid udp-pin remoteEndpoint port")
	}
	if _, err := validateRelayHost(host); err != nil {
		return nil, errors.New("invalid udp-pin remoteEndpoint host")
	}
	resolved, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, portStr))
	if err != nil {
		return nil, errors.New("cannot resolve udp-pin remoteEndpoint")
	}
	if resolved.IP == nil || resolved.IP.IsUnspecified() || resolved.IP.IsMulticast() {
		return nil, errors.New("invalid resolved udp-pin remoteEndpoint IP")
	}
	return resolved, nil
}

func setupUDPPinBridge(ctx context.Context, remoteEndpoint string, listenPort int) (endpoint string, done <-chan struct{}, stop func(), err error) {
	endpoint, done, _, stop, err = setupUDPPinBridgeWithControl(ctx, remoteEndpoint, listenPort)
	return endpoint, done, stop, err
}

func setupUDPPinBridgeWithControl(ctx context.Context, remoteEndpoint string, listenPort int) (endpoint string, done <-chan struct{}, redial func(), stop func(), err error) {
	if listenPort < 1 || listenPort > 65535 {
		return "", nil, nil, nil, errors.New("invalid udp-pin listenPort")
	}
	remoteAddr, err := resolveUDPPinEndpoint(remoteEndpoint)
	if err != nil {
		return "", nil, nil, nil, err
	}

	network := "udp6"
	localBind := &net.UDPAddr{IP: net.IPv6unspecified, Port: listenPort}
	if v4 := remoteAddr.IP.To4(); v4 != nil {
		network = "udp4"
		localBind = &net.UDPAddr{IP: net.IPv4zero, Port: listenPort}
		remoteAddr = &net.UDPAddr{IP: v4, Port: remoteAddr.Port}
	}

	dialRemote := func() (io.ReadWriteCloser, error) {
		return net.DialUDP(network, localBind, remoteAddr)
	}
	return setupUDPPinBridgeWithDialerControl(ctx, dialRemote, udpPinRedialMinInterval)
}

func setupUDPPinBridgeWithDialer(
	ctx context.Context,
	dialRemote func() (io.ReadWriteCloser, error),
	minRedialInterval time.Duration,
) (endpoint string, done <-chan struct{}, stop func(), err error) {
	endpoint, done, _, stop, err = setupUDPPinBridgeWithDialerControl(ctx, dialRemote, minRedialInterval)
	return endpoint, done, stop, err
}

func setupUDPPinBridgeWithDialerControl(
	ctx context.Context,
	dialRemote func() (io.ReadWriteCloser, error),
	minRedialInterval time.Duration,
) (endpoint string, done <-chan struct{}, redial func(), stop func(), err error) {
	localConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return "", nil, nil, nil, err
	}
	initialRemote, err := dialRemote()
	if err != nil {
		localConn.Close()
		return "", nil, nil, nil, err
	}

	upstream := newUDPPinUpstream(initialRemote, dialRemote, minRedialInterval)
	session, cancel := context.WithCancel(ctx)
	finished := make(chan struct{})
	var peer atomic.Pointer[netip.AddrPort]
	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		<-session.Done()
		localConn.Close()
		upstream.close()
	}()

	// Local loopback (mihomo WG) -> fixed-source-port remote UDP socket.
	go func() {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, relayMaxDatagram)
		localSelf := localConn.LocalAddr().(*net.UDPAddr).AddrPort()
		var current netip.AddrPort
		for {
			n, from, err := localConn.ReadFromUDPAddrPort(buf)
			if err != nil {
				if session.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				if isTransientUDPError(err) {
					continue
				}
				return
			}
			if n == 0 || from.Addr() != localSelf.Addr() || from == localSelf {
				continue
			}
			isInit := isWireGuardInitiation(buf[:n])
			if !current.IsValid() {
				if !isInit {
					continue
				}
				current = from
				cp := from
				peer.Store(&cp)
			} else if from != current {
				if isInit {
					current = from
					cp := from
					peer.Store(&cp)
				} else {
					continue
				}
			}

			conn, ok := upstream.current()
			if !ok {
				return
			}
			if conn == nil {
				conn, ok = upstream.redial(nil)
				if !ok {
					return
				}
				if conn == nil {
					continue
				}
			}
			if _, err := conn.Write(buf[:n]); err != nil {
				if session.Err() != nil {
					return
				}
				if isNetworkChangeUDPError(err) || errors.Is(err, net.ErrClosed) {
					next, ok := upstream.redial(conn)
					if !ok {
						return
					}
					if next != nil {
						if _, retryErr := next.Write(buf[:n]); retryErr != nil {
							if session.Err() != nil {
								return
							}
							if isNetworkChangeUDPError(retryErr) {
								if _, ok := upstream.redial(next); !ok {
									return
								}
								continue
							}
							if errors.Is(retryErr, net.ErrClosed) || isTransientUDPError(retryErr) {
								continue
							}
							return
						}
					}
					continue
				}
				if isTransientUDPError(err) {
					continue
				}
				return
			}
		}
	}()

	// Remote UDP socket -> local loopback (mihomo WG).
	go func() {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, relayMaxDatagram)
		for {
			conn, ok := upstream.waitForConn(session)
			if !ok {
				return
			}
			n, err := conn.Read(buf)
			if err != nil {
				if session.Err() != nil {
					return
				}
				if isNetworkChangeUDPError(err) {
					if _, ok := upstream.redial(conn); !ok {
						return
					}
					continue
				}
				if errors.Is(err, net.ErrClosed) {
					cur, ok := upstream.current()
					if !ok || cur == conn {
						return
					}
					continue
				}
				if isTransientUDPError(err) {
					continue
				}
				return
			}
			if n == 0 {
				continue
			}
			if target := peer.Load(); target != nil {
				if _, err := localConn.WriteToUDPAddrPort(buf[:n], *target); err != nil {
					if session.Err() != nil || errors.Is(err, net.ErrClosed) {
						return
					}
					if isTransientUDPError(err) {
						continue
					}
					return
				}
			}
		}
	}()

	go func() {
		wg.Wait()
		close(finished)
	}()

	redial = func() {
		_, _ = upstream.forceRedial()
	}

	var stopOnce sync.Once
	stop = func() {
		stopOnce.Do(func() {
			cancel()
		})
		<-finished
	}

	return localConn.LocalAddr().String(), finished, redial, stop, nil
}

type udpPinUpstream struct {
	redialMu         sync.Mutex
	mu               sync.Mutex
	conn             io.ReadWriteCloser
	dial             func() (io.ReadWriteCloser, error)
	minInterval      time.Duration
	retryDelays      []time.Duration
	recoveryBase     time.Duration
	recoveryMax      time.Duration
	recoveryTimer    *time.Timer
	recoveryAttempts int
	lastAttempt      time.Time
	closed           bool
	closeCh          chan struct{}
	changed          chan struct{}
}

func newUDPPinUpstream(
	initial io.ReadWriteCloser,
	dial func() (io.ReadWriteCloser, error),
	minInterval time.Duration,
) *udpPinUpstream {
	return &udpPinUpstream{
		conn:         initial,
		dial:         dial,
		minInterval:  minInterval,
		retryDelays:  udpPinAddrInUseRetryDelays,
		recoveryBase: udpPinAddrInUseRecoveryBase,
		recoveryMax:  udpPinAddrInUseRecoveryMax,
		closeCh:      make(chan struct{}),
		changed:      make(chan struct{}),
	}
}

func (u *udpPinUpstream) notifyLocked() {
	close(u.changed)
	u.changed = make(chan struct{})
}

func (u *udpPinUpstream) stopRecoveryTimerLocked() {
	if u.recoveryTimer != nil {
		u.recoveryTimer.Stop()
		u.recoveryTimer = nil
	}
}

func (u *udpPinUpstream) scheduleRecoveryLocked() {
	if u.closed || u.conn != nil {
		return
	}
	u.stopRecoveryTimerLocked()
	delay := u.recoveryBase
	if delay <= 0 {
		delay = udpPinAddrInUseRecoveryBase
	}
	maxDelay := u.recoveryMax
	if maxDelay < delay {
		maxDelay = delay
	}
	for i := 0; i < u.recoveryAttempts && delay < maxDelay; i++ {
		delay *= 2
		if delay > maxDelay {
			delay = maxDelay
		}
	}
	u.recoveryAttempts++
	u.recoveryTimer = time.AfterFunc(delay, func() {
		_, _ = u.recoverRedial()
	})
}

func (u *udpPinUpstream) close() {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.closed = true
	u.stopRecoveryTimerLocked()
	close(u.closeCh)
	conn := u.conn
	u.conn = nil
	u.notifyLocked()
	u.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (u *udpPinUpstream) current() (io.ReadWriteCloser, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.conn, !u.closed
}

func (u *udpPinUpstream) waitForConn(ctx context.Context) (io.ReadWriteCloser, bool) {
	for {
		u.mu.Lock()
		if u.closed {
			u.mu.Unlock()
			return nil, false
		}
		if u.conn != nil {
			conn := u.conn
			u.mu.Unlock()
			return conn, true
		}
		ch := u.changed
		u.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, false
		case <-ch:
		}
	}
}

func (u *udpPinUpstream) dialWithAddrInUseRetry() (io.ReadWriteCloser, error) {
	next, err := u.dial()
	if err == nil || !errors.Is(err, syscall.EADDRINUSE) {
		return next, err
	}
	for _, delay := range u.retryDelays {
		timer := time.NewTimer(delay)
		select {
		case <-u.closeCh:
			timer.Stop()
			return nil, net.ErrClosed
		case <-timer.C:
		}
		next, err = u.dial()
		if err == nil || !errors.Is(err, syscall.EADDRINUSE) {
			return next, err
		}
	}
	return nil, err
}

func (u *udpPinUpstream) redial(failed io.ReadWriteCloser) (io.ReadWriteCloser, bool) {
	return u.redialInternal(failed, false, false)
}

func (u *udpPinUpstream) forceRedial() (io.ReadWriteCloser, bool) {
	return u.redialInternal(nil, true, true)
}

func (u *udpPinUpstream) recoverRedial() (io.ReadWriteCloser, bool) {
	return u.redialInternal(nil, false, true)
}

func (u *udpPinUpstream) redialInternal(failed io.ReadWriteCloser, forceEvict bool, bypassCooldown bool) (io.ReadWriteCloser, bool) {
	u.redialMu.Lock()
	defer u.redialMu.Unlock()

	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return nil, false
	}
	if !forceEvict && u.conn != nil && u.conn != failed {
		conn := u.conn
		u.mu.Unlock()
		return conn, true
	}

	var old io.ReadWriteCloser
	if u.conn != nil && (forceEvict || u.conn == failed) {
		old = u.conn
		u.conn = nil
		u.notifyLocked()
	}

	now := time.Now()
	throttled := !bypassCooldown && !u.lastAttempt.IsZero() && now.Sub(u.lastAttempt) < u.minInterval
	if !throttled {
		u.lastAttempt = now
		u.stopRecoveryTimerLocked()
	}
	u.mu.Unlock()

	if old != nil {
		_ = old.Close()
	}
	if throttled {
		return nil, true
	}

	next, err := u.dialWithAddrInUseRetry()
	if err != nil {
		u.mu.Lock()
		open := !u.closed
		if open && errors.Is(err, syscall.EADDRINUSE) {
			u.scheduleRecoveryLocked()
		}
		u.mu.Unlock()
		return nil, open
	}

	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		_ = next.Close()
		return nil, false
	}
	u.stopRecoveryTimerLocked()
	u.recoveryAttempts = 0
	u.conn = next
	u.notifyLocked()
	u.mu.Unlock()
	return next, true
}

func isNetworkChangeUDPError(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.EHOSTDOWN) ||
		errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.ENETRESET) ||
		errors.Is(err, syscall.EADDRNOTAVAIL)
}

func isTransientUDPError(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EMSGSIZE) ||
		isNetworkChangeUDPError(err)
}
