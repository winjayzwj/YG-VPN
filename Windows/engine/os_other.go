//go:build !windows

package engine

import (
	"errors"
	"net"
	"os"
)

func protectDirectory(path string) error { return os.Chmod(path, 0700) }
func transientSocketError(error) bool    { return false }
func startChild(string, []string, [3]*os.File) (*child, error) {
	return nil, errors.New("VPN 核心需要 Windows")
}
func sshBinary() (string, error) { return "", errors.New("SSH 中继需要 Windows") }

func ownedSocket(net.Conn, uint32) bool { return false }

func ownsListener(int, uint32) (bool, error) {
	return false, errors.New("TCP 归属检查需要 Windows")
}
func readTCPListeners() ([]byte, error) { return nil, errors.New("TCP 归属检查需要 Windows") }
func readUDPTable() ([]byte, error)     { return nil, errors.New("UDP 归属检查需要 Windows") }
