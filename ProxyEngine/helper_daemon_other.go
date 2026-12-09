//go:build !darwin

package main

import (
	"context"
	"errors"
	"net"
	"syscall"
)

func peerCredentialsFromConn(_ *net.UnixConn) (peerCredentials, error) {
	return peerCredentials{}, errors.New("helper-daemon is only supported on macOS")
}

func procPIDPath(_ int) (string, error) {
	return "", errors.New("proc_pidpath is only supported on macOS")
}

func processAlive(_ int) bool {
	return false
}

func waitProcessExit(_ context.Context, _ int) (bool, bool) {
	return false, false
}

func statCtimeNano(_ *syscall.Stat_t) int64 {
	return 0
}

func verifyCodeSign(_, _ string) error {
	return nil
}
