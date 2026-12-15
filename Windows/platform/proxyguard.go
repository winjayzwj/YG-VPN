package platform

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"sync"
	"time"
)

// Recovery deliberately has no access to set, save or refresh.
type guardStore interface {
	listenerStore
	receipt() (*proxyReceipt, error)
	snapshot() (proxyState, error)
}

type guardStart func(string) (guardProcess, error)
type guardProcess struct {
	writer io.Closer
	done   <-chan struct{}
	abort  func()
}

type proxyGuard struct {
	sync.Mutex
	owner     string
	writer    io.Closer
	done      <-chan struct{}
	restarted bool
}

var proxyWatch proxyGuard

// ProxyWatchDone returns the current watchdog's exit signal. Subscribe again
// after successful recovery. A nil channel disables the select case.
func ProxyWatchDone() <-chan struct{} { return proxyWatch.channel() }

func (g *proxyGuard) channel() <-chan struct{} {
	g.Lock()
	defer g.Unlock()
	return g.done
}

// Avoid spawning a watchdog on an unattended connection that would yield.
// change verifies again after process startup and after saving the receipt.
func (l *ProxyLease) applyWatched(s proxyStore, g *proxyGuard, start guardStart, endpoint string, consent *ProxyConsent, ports []int) error {
	// An explicit action covers only the exact configuration visible before
	// launching the core. Do not persist a replacement baseline on failure.
	pref, durable := s.(proxyPreference)
	if durable && consent == nil {
		blocked, err := pref.autoBlocked()
		if err != nil || blocked {
			l.yield()
			return ErrProxyYielded
		}
	}
	plan := *l
	if consent != nil {
		plan.withdrawn = false
		plan.baseline = consent.before
		plan.yielded = plan.baseline == nil
	}
	read := func() (proxyState, [32]byte, error) { return settings(s) }
	if p, ok := s.(claimReader); ok {
		read = p.claimPolicy
	}
	current, policy, err := read()
	if err != nil && !errors.Is(err, ErrProxyYielded) {
		return err
	}
	if err != nil || !plan.mayReclaim(s, current) {
		if err := l.block(s); err != nil {
			return err
		}
		return ErrProxyYielded
	}
	// Automatic startup may only replace the exact DIRECT setting that
	// passed preflight, not a second disabled setting selected during startup.
	if plan.baseline == nil {
		r := &proxyReceipt{Before: current, PolicyHash: policy}
		if _, err := r.prior(s, true, nil); err != nil {
			l.yield()
			return ErrProxyYielded
		}
		plan.baseline = r
	}
	owner, err := g.ensure(start, consent != nil)
	if err != nil {
		l.yield()
		return err
	}
	l.owner = owner
	plan.owner = owner
	if err = plan.change(s, endpoint, false, ports...); err != nil {
		if plan.withdrawn {
			l.Withdraw()
		} else {
			l.yield()
		}
		if errors.Is(err, ErrProxyYielded) {
			if persist := l.block(s); persist != nil {
				return persist
			}
		}
		return err
	}
	*l = plan
	if durable && consent != nil {
		return pref.blockAuto(false)
	}
	return nil
}

func (g *proxyGuard) ensure(start guardStart, explicit bool) (string, error) {
	g.Lock()
	defer g.Unlock()
	return g.ensureLocked(start, explicit, nil)
}

func (g *proxyGuard) ensureLocked(start guardStart, explicit bool, confirm func() error) (string, error) {
	if explicit {
		g.restarted = false
	}
	if g.done != nil {
		select {
		case <-g.done:
			if g.writer != nil {
				_ = g.writer.Close()
				g.writer = nil
			}
		default:
			return g.owner, nil
		}
	}
	if g.restarted {
		return "", errors.New("系统代理守护进程反复退出")
	}
	if g.owner == "" {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return "", err
		}
		g.owner = hex.EncodeToString(nonce[:])
	}
	// A failed start also consumes the budget. Automatic reconnect cannot reset it.
	child, err := start(g.owner)
	g.restarted = err != nil || !explicit && g.done != nil
	if err != nil {
		return "", err
	}
	if confirm != nil {
		if err = confirm(); err != nil {
			child.abort()
			return "", err
		}
	}
	g.writer, g.done = child.writer, child.done
	return g.owner, nil
}

func (g *proxyGuard) recover(s guardStore, endpoint string, start guardStart) error {
	g.Lock()
	defer g.Unlock()
	check := func() error { return g.checkSession(s, endpoint) }
	if err := check(); err != nil {
		return err
	}
	_, err := g.ensureLocked(start, false, check)
	return err
}

// A listener lookup may outlast the settings it was meant to confirm.
func confirmEndpoint(s interface{ snapshot() (proxyState, error) }, endpoint string) error {
	current, err := s.snapshot()
	if err == nil && !current.usesProxy(endpoint) {
		return ErrProxyYielded
	}
	return err
}

func (g *proxyGuard) checkSession(s guardStore, endpoint string) error {
	r, err := s.receipt()
	if err != nil {
		return err
	}
	if err := confirmEndpoint(s, endpoint); err != nil {
		return err
	}
	if r == nil || g.owner == "" || r.Owner == "" {
		return errors.New("系统代理守护回执丢失")
	}
	if r.Owner != g.owner || r.Applied.Server != endpoint {
		return ErrProxyYielded
	}
	id, err := listenerAt(s, endpoint, false)
	if err != nil {
		return err
	}
	if id.PID == 0 || r.AppliedListener.PID == 0 {
		return errors.New("无法确认系统代理监听进程")
	}
	if id != r.AppliedListener {
		return ErrProxyYielded
	}
	return confirmEndpoint(s, endpoint)
}

const guardReady = "R"

func acknowledgeGuard(in io.Reader, out io.Writer) (string, error) {
	var key [32]byte
	if _, err := io.ReadFull(in, key[:]); err != nil {
		return "", err
	}
	owner := string(key[:])
	if _, err := hex.DecodeString(owner); err != nil {
		return "", errors.New("invalid proxy watchdog session")
	}
	if _, err := io.WriteString(out, guardReady); err != nil {
		return "", err
	}
	return owner, nil
}

func waitGuardReady(in io.Reader, done <-chan struct{}, timeout time.Duration) error {
	ack := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := io.ReadFull(in, b[:])
		if err == nil && string(b[:]) != guardReady {
			err = errors.New("invalid proxy watchdog acknowledgement")
		}
		ack <- err
	}()
	select {
	case <-time.After(timeout):
		return errors.New("系统代理守护进程就绪超时")
	case err := <-ack:
		if err != nil {
			return err
		}
		select {
		case <-done:
		default:
			return nil
		}
	case <-done:
	}
	return errors.New("系统代理守护进程提前退出")
}
