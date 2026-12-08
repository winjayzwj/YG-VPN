//go:build !windows

package main

import (
	"context"
	"errors"
)

func pingHost(context.Context, string) (int64, error) {
	return 0, errors.New("ICMP 探测需要 Windows")
}
func showError(string) {}
