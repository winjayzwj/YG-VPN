//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	platformProcessStartTime = darwinProcessStartTime
}

func darwinProcessStartTime(pid int) (int64, int64, bool) {
	if pid <= 0 {
		return 0, 0, false
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kp == nil {
		return 0, 0, false
	}
	return kp.Proc.P_starttime.Sec, int64(kp.Proc.P_starttime.Usec), true
}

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

func waitProcessExit(ctx context.Context, pid int) (exited bool, supported bool) {
	if pid <= 0 {
		return true, true
	}
	if ctx.Err() != nil {
		return false, true
	}

	syscall.ForkLock.RLock()
	kq, err := unix.Kqueue()
	if err == nil {
		unix.CloseOnExec(kq)
	}
	var pipeFds [2]int
	var pipeErr error
	if err == nil {
		pipeErr = unix.Pipe(pipeFds[:])
		if pipeErr == nil {
			unix.CloseOnExec(pipeFds[0])
			unix.CloseOnExec(pipeFds[1])
		}
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return false, false
	}
	defer unix.Close(kq)
	if pipeErr != nil {
		return false, false
	}

	readFd, writeFd := pipeFds[0], pipeFds[1]
	stopWake := make(chan struct{})
	wakeDone := make(chan struct{})
	go func() {
		defer close(wakeDone)
		select {
		case <-ctx.Done():
		case <-stopWake:
		}
		_ = unix.Close(writeFd)
	}()
	defer func() {
		close(stopWake)
		<-wakeDone
		_ = unix.Close(readFd)
	}()

	readReg := []unix.Kevent_t{{
		Ident:  uint64(readFd),
		Filter: unix.EVFILT_READ,
		Flags:  unix.EV_ADD | unix.EV_ONESHOT,
	}}
	for {
		_, err = unix.Kevent(kq, readReg, nil, nil)
		if !errors.Is(err, unix.EINTR) {
			break
		}
		if ctx.Err() != nil {
			return false, true
		}
	}
	if err != nil {
		return false, false
	}

	procReg := []unix.Kevent_t{{
		Ident:  uint64(pid),
		Filter: unix.EVFILT_PROC,
		Flags:  unix.EV_ADD | unix.EV_ONESHOT,
		Fflags: unix.NOTE_EXIT,
	}}
	for {
		_, err = unix.Kevent(kq, procReg, nil, nil)
		if !errors.Is(err, unix.EINTR) {
			break
		}
		if ctx.Err() != nil {
			return false, true
		}
	}
	if err != nil {
		if errors.Is(err, unix.ESRCH) {
			return true, true
		}
		return false, false
	}

	if check := processExitCheckFromContext(ctx); check != nil && !check() {
		return true, true
	}
	if ctx.Err() != nil {
		return false, true
	}

	var events [2]unix.Kevent_t
	for {
		n, err := unix.Kevent(kq, nil, events[:], nil)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return false, false
		}
		sawWake := false
		for _, ev := range events[:n] {
			switch ev.Filter {
			case unix.EVFILT_PROC:
				if ev.Flags&unix.EV_ERROR != 0 {
					if unix.Errno(ev.Data) == unix.ESRCH {
						return true, true
					}
					return false, false
				}
				return true, true
			case unix.EVFILT_READ:
				sawWake = true
			}
		}
		if sawWake {
			return false, true
		}
	}
}

var (
	helperSelfTeamIDMu       sync.Mutex
	helperSelfTeamIDResolved bool
	helperSelfTeamIDVal      string
)

func helperSelfTeamID() string {
	helperSelfTeamIDMu.Lock()
	defer helperSelfTeamIDMu.Unlock()
	if helperSelfTeamIDResolved {
		return helperSelfTeamIDVal
	}
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return ""
	}
	if realExe, err := filepath.EvalSymlinks(exe); err == nil && realExe != "" {
		exe = realExe
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/codesign", "-dvv", "--", exe).CombinedOutput()
	if err != nil {
		return ""
	}
	info := parseCodeSignInfo(string(out))
	if hasRealTeamIdentifier(info.TeamIdentifier) {
		helperSelfTeamIDVal = info.TeamIdentifier
	}
	helperSelfTeamIDResolved = true
	return helperSelfTeamIDVal
}

func statCtimeNano(st *syscall.Stat_t) int64 {
	return st.Ctimespec.Nano()
}

func verifyCodeSign(targetPath, expectedIdentifier string) error {
	expectedTeamID := helperSelfTeamID()
	if !hasRealTeamIdentifier(expectedTeamID) {
		return nil
	}
	if targetPath == "" {
		return errors.New("empty code signature target path")
	}

	verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer verifyCancel()
	if out, err := exec.CommandContext(verifyCtx, "/usr/bin/codesign", "--verify", "--strict", "--", targetPath).CombinedOutput(); err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("code signature verification failed: %s", detail)
		}
		return fmt.Errorf("code signature verification failed: %w", err)
	}

	infoCtx, infoCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer infoCancel()
	out, err := exec.CommandContext(infoCtx, "/usr/bin/codesign", "-dvv", "--", targetPath).CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("failed to inspect code signature: %s", detail)
		}
		return fmt.Errorf("failed to inspect code signature: %w", err)
	}
	return verifyCodeSignMetadata(parseCodeSignInfo(string(out)), expectedTeamID, expectedIdentifier)
}
