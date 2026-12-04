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
)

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

func runRelayBridge(ctx context.Context, input io.ReadCloser, out io.Writer) error {
	defer input.Close()

	var cfg relayBridgeConfig
	configured := make(chan error, 1)
	stdinEnd := make(chan error, 1)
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
			var msg struct {
				Type string `json:"type"`
			}
			raw := sc.Bytes()
			parseErr := json.Unmarshal(raw, &msg)
			clear(raw)
			if parseErr == nil && msg.Type == "stop" {
				stdinEnd <- nil
				return
			}
			stdinEnd <- errors.New("unexpected relay-bridge control message")
			return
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
		endpoint   string
		bridgeDone <-chan struct{}
		stopBridge func()
		err        error
	)

	switch mode {
	case "ssh":
		sshCfg := cfg.relayConfig
		if sshCfg.Host == "" && cfg.Relay != nil {
			sshCfg = *cfg.Relay
		}
		endpoint, bridgeDone, stopBridge, err = setupRelayWithOptions(ctx, sshCfg, relayOptions{pinSameProcess: false})
		if err != nil {
			return err
		}
	case "udp-pin":
		endpoint, bridgeDone, stopBridge, err = setupUDPPinBridge(ctx, cfg.RemoteEndpoint, cfg.ListenPort)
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

	select {
	case <-ctx.Done():
		return nil
	case err := <-stdinEnd:
		return err
	case <-bridgeDone:
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("relay-bridge backend stopped unexpectedly")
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
	if listenPort < 1 || listenPort > 65535 {
		return "", nil, nil, errors.New("invalid udp-pin listenPort")
	}
	remoteAddr, err := resolveUDPPinEndpoint(remoteEndpoint)
	if err != nil {
		return "", nil, nil, err
	}

	network := "udp6"
	localBind := &net.UDPAddr{IP: net.IPv6unspecified, Port: listenPort}
	if v4 := remoteAddr.IP.To4(); v4 != nil {
		network = "udp4"
		localBind = &net.UDPAddr{IP: net.IPv4zero, Port: listenPort}
		remoteAddr = &net.UDPAddr{IP: v4, Port: remoteAddr.Port}
	}

	localConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return "", nil, nil, err
	}
	remoteConn, err := net.DialUDP(network, localBind, remoteAddr)
	if err != nil {
		localConn.Close()
		return "", nil, nil, err
	}

	session, cancel := context.WithCancel(ctx)
	finished := make(chan struct{})
	var peer atomic.Pointer[netip.AddrPort]
	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		<-session.Done()
		localConn.Close()
		remoteConn.Close()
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
			if !current.IsValid() {
				current = from
				cp := from
				peer.Store(&cp)
			} else if from != current {
				if isWireGuardInitiation(buf[:n]) {
					current = from
					cp := from
					peer.Store(&cp)
				} else {
					continue
				}
			}
			if _, err := remoteConn.Write(buf[:n]); err != nil {
				if session.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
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
			n, err := remoteConn.Read(buf)
			if err != nil {
				if session.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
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

	var stopOnce sync.Once
	stop = func() {
		stopOnce.Do(func() {
			cancel()
		})
		<-finished
	}

	return localConn.LocalAddr().String(), finished, stop, nil
}

func isTransientUDPError(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.EAGAIN)
}
