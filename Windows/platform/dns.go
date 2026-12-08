package platform

import (
	"sync"
	"time"
)

// DNSFlushStatus reports non-sensitive metadata about recent OS DNS cache flushes.
type DNSFlushStatus struct {
	Supported bool      `json:"supported"`
	Count     int64     `json:"count"`
	LastAt    time.Time `json:"lastAt,omitzero"`
	LastError string    `json:"lastError,omitempty"`
}

var (
	// flushDNSCacheImpl is the platform implementation invoked by FlushDNSCache.
	// Package tests may replace it to observe calls without touching host DNS state.
	flushDNSCacheImpl = flushSystemDNSCache

	dnsFlushMu     sync.RWMutex
	dnsFlushStatus = DNSFlushStatus{Supported: dnsFlushSupported}
)

// FlushDNSCache clears the OS DNS resolver cache so stale Fake-IP entries
// (e.g. 198.18.0.0/16) do not linger after proxy or TUN teardown.
func FlushDNSCache() error {
	fn := flushDNSCacheImpl
	var err error
	if fn != nil {
		err = fn()
	}
	dnsFlushMu.Lock()
	dnsFlushStatus.Count++
	dnsFlushStatus.LastAt = time.Now()
	if err != nil {
		dnsFlushStatus.LastError = err.Error()
	} else {
		dnsFlushStatus.LastError = ""
	}
	dnsFlushMu.Unlock()
	return err
}

// LastDNSFlush returns a snapshot of the most recent DNS cache flush status.
func LastDNSFlush() DNSFlushStatus {
	dnsFlushMu.RLock()
	defer dnsFlushMu.RUnlock()
	return dnsFlushStatus
}
