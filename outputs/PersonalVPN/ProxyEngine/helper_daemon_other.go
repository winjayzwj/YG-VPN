//go:build !darwin

package main

import (
	"errors"
	"net"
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
