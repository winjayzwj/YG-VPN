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

type policyReader interface{ policyHash() ([32]byte, error) }

func (r *proxyReceipt) prior(s proxyStore, capture bool, owned []int) (proxyState, error) {
	if p, ok := s.(policyReader); ok && capture {
		hash, err := p.policyHash()
		if err != nil {
			return proxyState{}, err
		}
		r.policy = hash
	}
	table, ok := s.(listenerStore)
	if !ok {
		return sanitizeDeadLoopbackProxy(r.Before, owned...), nil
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
			if id.PID == 0 {
				continue
			}
			if ep == r.Applied.Server || listener.PID != 0 && listener != id {
				return false
			}
			if capture {
				r.BeforeListeners[ep] = id
			} else if id != r.BeforeListeners[ep] {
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
	current, err := store.snapshot()
	if err != nil {
		return &ProxyConsent{}
	}
	r := &proxyReceipt{Before: current}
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
		hash, err := p.policyHash()
		return err == nil && r.policy == hash
	}
	return true
}

func (state proxyState) localPorts() []int {
	if state.Flags&proxyTypeProxy == 0 {
		return nil
	}
	var ports []int
	for _, segment := range proxySegments(state.Server) {
		host, port, local, valid := parseProxySegment(segment)
		if !valid || !local {
			continue
		}
		ip, _ := netip.ParseAddr(host)
		if strings.EqualFold(host, "localhost") || ip.Unmap().String() == "127.0.0.1" {
			ports = append(ports, port)
		}
	}
	return ports
}
