//go:build !windows

package platform

func RunProxyWatchdog() error { return ErrUnsupported }
