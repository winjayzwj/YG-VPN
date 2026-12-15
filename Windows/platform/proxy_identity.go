package platform

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// A PID alone can be recycled between the durable intent and recovery.
type listenerID struct {
	PID     uint32
	Started uint64
}

type listenerStore interface {
	listener(endpoint string, requireChild bool) (pid uint32, started uint64, err error)
}

func listenerAt(s listenerStore, endpoint string, requireChild bool) (listenerID, error) {
	pid, started, err := s.listener(endpoint, requireChild)
	if err != nil {
		return listenerID{}, err
	}
	if (pid == 0) != (started == 0) || requireChild && pid == 0 {
		return listenerID{}, errors.New("unconfirmed proxy listener")
	}
	return listenerID{pid, started}, nil
}

func (r *proxyReceipt) checkChild(s proxyStore) error {
	if table, ok := s.(listenerStore); ok {
		id, err := listenerAt(table, r.Applied.Server, true)
		if err != nil {
			return err
		}
		if id != r.AppliedListener {
			return errors.New("system proxy listener changed")
		}
	}
	return nil
}

// A dead listener still needs cleanup. A live stranger (including one on a
// legacy receipt without identity) owns its settings and must be left alone.
func (r *proxyReceipt) replaced(s proxyStore) (bool, error) {
	table, ok := s.(listenerStore)
	if !ok {
		return false, nil
	}
	id, err := listenerAt(table, r.Applied.Server, false)
	return id.PID != 0 && id != r.AppliedListener, err
}

var errProxyNotice = errors.New("系统代理设置在写入期间发生变化，已保留恢复记录")

// Claiming an endpoint must also account for an inherited bypass policy.
// Restoration still reads that same policy, but may need to remove our port.
type claimReader interface {
	claimPolicy() (proxyState, [32]byte, error)
}

type proxyWrite struct {
	from, to proxyState
	policy   [32]byte
	claim    bool
	owners   func() error
}

// A change notification also catches a transition away and back during the read.
func (w proxyWrite) check(s policyReader, changed func() (bool, error)) error {
	read := s.snapshotPolicy
	if view, ok := s.(claimReader); ok && w.claim {
		read = view.claimPolicy
	}
	live, hash, err := read()
	if err != nil {
		return err
	}
	if live != w.from || hash != w.policy {
		return ErrProxyYielded
	}
	var conflict error
	if w.owners != nil {
		conflict = w.owners()
	}
	dirty, err := changed()
	if err != nil {
		return err
	}
	if dirty {
		return errProxyNotice
	}
	return conflict
}

var errPriorUnknown = errors.New("旧代理缺少监听进程记录")
var errPriorChanged = errors.New("写入前原代理的监听者已变化")

// The native writer checks identities after its final settings query. Use one
// table per family for both sides of the handoff, never across two writes.
func (r *proxyReceipt) write(s proxyStore, from, to proxyState, policy [32]byte) error {
	claim := to == r.Applied
	w := proxyWrite{from: from, to: to, policy: policy, claim: claim}
	if _, native := s.(listenerStore); native {
		w.owners = func() error {
			view := s
			if batch, ok := s.(interface{ batchListeners() proxyStore }); ok {
				view = batch.batchListeners()
			}
			switch {
			case claim:
				if r.safePrior(view, from) != from {
					return ErrProxyYielded
				}
				return r.checkChild(view)
			case from.usesProxy(r.Applied.Server):
				replaced, err := r.replaced(view)
				if err != nil {
					return err
				}
				if replaced {
					return ErrProxyYielded
				}
				if r.safePrior(view, to) != to {
					return errPriorChanged
				}
			case r.safePrior(view, from) != to:
				// A correction can only remove the same unverified endpoints.
				return errPriorChanged
			}
			return nil
		}
		// Do not carry a receipt across a changed target. Reuse the same
		// ownership check at the native boundary, after policy readback.
		if !claim {
			if err := w.owners(); err != nil {
				return err
			}
			// The prior-listener lookup itself can race a handoff. Check
			// the session again before passing control to the native setter.
			if from.usesProxy(r.Applied.Server) {
				replaced, err := r.replaced(s)
				if err != nil {
					return err
				}
				if replaced {
					return ErrProxyYielded
				}
			}
			live, hash, err := settings(s)
			if err != nil {
				return err
			}
			if live != from || hash != policy {
				return ErrProxyYielded
			}
		}
	}
	return s.set(w)
}

func (r *proxyReceipt) stageReturn(s proxyStore, target proxyState) error {
	if target.Flags&proxyTypeProxy == 0 {
		return nil
	}
	r.Unverified = &target
	return s.save(r)
}

func (r *proxyReceipt) safePrior(s proxyStore, state proxyState) proxyState {
	copy := *r
	copy.Before = state
	safe, _ := copy.prior(s, false, nil)
	return safe
}

func (l *ProxyLease) block(s proxyStore) error {
	l.yield()
	if pref, ok := s.(proxyPreference); ok {
		return pref.blockAuto(true)
	}
	return nil
}

type policyReader interface {
	snapshotPolicy() (proxyState, [32]byte, error)
}

func settings(s proxyStore) (proxyState, [32]byte, error) {
	if p, ok := s.(policyReader); ok {
		return p.snapshotPolicy()
	}
	v, err := s.snapshot()
	return v, [32]byte{}, err
}

func (r *proxyReceipt) prior(s proxyStore, capture bool, owned []int) (proxyState, error) {
	table, ok := s.(listenerStore)
	if !ok {
		return sanitizeDeadLoopbackProxy(r.Before, owned...), nil
	}
	if r.Before.Flags&proxyTypeProxy != 0 && strings.Contains(r.Before.Server, ",") {
		// A fallback list cannot be partially reconstructed as a WinINet
		// scheme map. Never take it over or re-enable it without proof.
		return withoutManualProxy(r.Before), errPriorUnknown
	}
	if capture {
		r.BeforeListeners = make(map[string]listenerID)
	} else {
		// A stale list of session ports cannot rule out a new IPv4 listener on localhost.
		owned = nil
	}
	var queryErr error
	state := filterLoopbackProxy(r.Before, owned, func(host string, port int) bool {
		hosts := []string{host}
		if strings.EqualFold(host, "localhost") {
			// Both families are possible destinations. One trusted family does not vouch for the other.
			hosts = []string{"127.0.0.1", "::1"}
		}
		var listener listenerID
		for _, h := range hosts {
			addr, err := netip.ParseAddr(h)
			if err != nil {
				return false
			}
			ep := net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(port))
			id, err := listenerAt(table, ep, false)
			if err != nil {
				queryErr = err
				return false
			}
			// localhost and a numeric alias can refer to the same endpoint.
			// Neither a different PID nor a transition from idle may replace
			// the first identity observed during this consent.
			if capture {
				if first, seen := r.BeforeListeners[ep]; seen && first != id {
					queryErr = ErrProxyYielded
					return false
				}
				r.BeforeListeners[ep] = id
			}
			if id.PID == 0 {
				continue
			}
			if ep == r.Applied.Server || listener.PID != 0 && listener != id {
				return false
			}
			if !capture && id != r.BeforeListeners[ep] {
				if _, recorded := r.BeforeListeners[ep]; !recorded {
					queryErr = errPriorUnknown
				}
				return false
			}
			listener = id
		}
		return listener.PID != 0
	})
	return state, queryErr
}

// ProxyConsent is scoped to one foreground request. A nil pointer means
// automatic recovery. An empty snapshot means explicit consent was unsafe.
type ProxyConsent struct{ before *proxyReceipt }

func captureProxyConsent(store proxyStore) *ProxyConsent {
	current, policy, err := settings(store)
	if err != nil {
		return &ProxyConsent{}
	}
	r := &proxyReceipt{Before: current, PolicyHash: policy}
	prior, err := r.prior(store, true, nil)
	if err != nil || prior != current {
		return &ProxyConsent{}
	}
	return &ProxyConsent{before: r}
}

func (r *proxyReceipt) matchesPrior(store proxyStore, current proxyState) bool {
	if current != r.Before {
		return false
	}
	prior, err := r.prior(store, false, nil)
	if err != nil || prior != current {
		return false
	}
	if p, ok := store.(policyReader); ok {
		live, hash, err := p.snapshotPolicy()
		return err == nil && live == current && r.PolicyHash == hash
	}
	return true
}

func (state proxyState) localPorts() []int {
	if state.Flags&proxyTypeProxy == 0 {
		return nil
	}
	var ports []int
	for _, span := range proxyEntry.FindAllStringIndex(state.Server, -1) {
		for segment := range strings.SplitSeq(state.Server[span[0]:span[1]], ",") {
			host, port, local, _ := parseProxySegment(segment)
			if local && port != 0 && (host == "localhost" || host == "127.0.0.1") {
				ports = append(ports, port)
			}
		}
	}
	return ports
}
