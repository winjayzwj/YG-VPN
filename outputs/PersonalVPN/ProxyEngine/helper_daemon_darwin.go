//go:build darwin

package main

import (
	"errors"
	"net"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func peerCredentialsFromConn(conn *net.UnixConn) (peerCredentials, error) {
	if conn == nil {
		return peerCredentials{}, errors.New("nil unix connection")
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return peerCredentials{}, err
	}
	var (
		pid    int
		cred   *unix.Xucred
		pidErr error
		uidErr error
	)
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		pid, pidErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		cred, uidErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); ctrlErr != nil {
		return peerCredentials{}, ctrlErr
	}
	if pidErr != nil {
		return peerCredentials{}, pidErr
	}
	if uidErr != nil {
		return peerCredentials{}, uidErr
	}
	const darwinXucredVersion = 0 // XUCRED_VERSION from <sys/ucred.h>
	if pid <= 0 || cred == nil || cred.Version != darwinXucredVersion {
		return peerCredentials{}, errors.New("invalid peer credentials")
	}
	execPath, err := procPIDPath(pid)
	if err != nil || execPath == "" {
		return peerCredentials{}, errors.New("cannot resolve caller executable path")
	}
	var gid uint32
	if cred.Ngroups > 0 {
		gid = cred.Groups[0]
	}
	return peerCredentials{
		PID:      pid,
		UID:      cred.Uid,
		GID:      gid,
		ExecPath: execPath,
	}, nil
}

func procPIDPath(pid int) (string, error) {
	if pid <= 0 {
		return "", errors.New("invalid pid")
	}
	var path [4096]byte
	_, _, errno := syscall.Syscall6(
		syscall.SYS_PROC_INFO,
		2, // PROC_INFO_CALL_PIDINFO
		uintptr(pid),
		11, // PROC_PIDPATHINFO
		0,
		uintptr(unsafe.Pointer(&path[0])),
		uintptr(len(path)),
	)
	if errno != 0 {
		return "", errno
	}
	name, _, ok := strings.Cut(string(path[:]), "\x00")
	if !ok || name == "" {
		return "", errors.New("empty process path")
	}
	return name, nil
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := unix.Kill(pid, 0)
	return err == nil || errors.Is(err, unix.EPERM)
}
