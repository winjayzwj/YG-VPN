//go:build !windows

package platform

func RunProxyWatchdog() error { return ErrUnsupported }

func RecoverProxyWatchdog(string) error { return ErrUnsupported }
