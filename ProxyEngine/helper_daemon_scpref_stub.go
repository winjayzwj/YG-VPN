//go:build !darwin || !cgo

package main

func scPrefReadAllProxies() ([]scPrefServiceSnapshot, error) {
	return nil, errSCPreferencesUnavailable
}

func scPrefApplyBatch(_ []scPrefServiceUpdate) error {
	return errSCPreferencesUnavailable
}
