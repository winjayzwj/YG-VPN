//go:build !windows

package platform

const dnsFlushSupported = false

func flushSystemDNSCache() error { return nil }
