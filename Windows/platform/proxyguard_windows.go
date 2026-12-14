package platform

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// EOF on the inherited pipe also arrives if Task Manager kills the desktop.
// The return pipe confirms the child actually parsed the owner before Apply.
func startProxyGuard(owner string) (guardProcess, error) {
	exe, err := os.Executable()
	if err != nil {
		return guardProcess{}, err
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return guardProcess{}, err
	}
	defer reader.Close()
	ack, ready, err := os.Pipe()
	if err != nil {
		writer.Close()
		return guardProcess{}, err
	}
	defer ack.Close()
	cmd := exec.Command(exe, "--proxy-watchdog")
	cmd.Stdin, cmd.Stdout = reader, ready
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	err = cmd.Start()
	ready.Close()
	if err != nil {
		writer.Close()
		return guardProcess{}, err
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	abort := func() {
		// Never signal parent EOF to a partially armed replacement.
		_ = cmd.Process.Kill()
		writer.Close()
	}
	if _, err = writer.WriteString(owner); err == nil {
		err = waitGuardReady(ack, done, 5*time.Second)
	}
	if err != nil {
		abort()
		return guardProcess{}, err
	}
	return guardProcess{writer, done, abort}, nil
}

// RecoverProxyWatchdog re-arms only our still-active session. It never writes
// WinINet or the receipt. On ErrProxyYielded stop watching; on other errors
// stop the session and release via the normal owner-checked Restore path.
func RecoverProxyWatchdog(endpoint string) error {
	if !validEndpoint(endpoint) {
		return errors.New("invalid proxy watchdog endpoint")
	}
	return withProxyStore(registry.QUERY_VALUE, false, func(s winProxy) error {
		return proxyWatch.recover(s, endpoint, startProxyGuard)
	})
}

func RunProxyWatchdog() error {
	owner, err := acknowledgeGuard(os.Stdin, os.Stdout)
	if err != nil {
		return err
	}
	var extra [1]byte
	n, err := os.Stdin.Read(extra[:])
	if n != 0 || (err != io.EOF && !errors.Is(err, windows.ERROR_BROKEN_PIPE)) {
		return errors.New("invalid proxy watchdog signal")
	}
	return (&ProxyLease{owner: owner}).Restore()
}
