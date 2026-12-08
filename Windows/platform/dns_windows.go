//go:build windows

package platform

import "golang.org/x/sys/windows"

const dnsFlushSupported = true

var (
	dnsapi                = windows.NewLazySystemDLL("dnsapi.dll")
	dnsFlushResolverCache = dnsapi.NewProc("DnsFlushResolverCache")
)

// flushSystemDNSCache invokes dnsapi.dll!DnsFlushResolverCache directly so the
// Windows DNS cache is cleared in milliseconds without spawning a console window.
func flushSystemDNSCache() error {
	if err := dnsFlushResolverCache.Find(); err != nil {
		return winerr("locate DnsFlushResolverCache", err)
	}
	ok, _, err := dnsFlushResolverCache.Call()
	if ok == 0 {
		return winerr("flush Windows DNS cache", err)
	}
	return nil
}
