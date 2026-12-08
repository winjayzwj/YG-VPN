package platform

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"

	"golang.org/x/sys/windows"
)

var proxyWatch struct {
	sync.Mutex
	owner  string
	writer *os.File
	done   chan struct{}
}

// EOF on an inherited anonymous pipe also arrives after Task Manager terminates the desktop.
// Compare the saved owner inside the proxy mutex so a later launch keeps its own settings.
func ensureProxyWatchdog() (string, error) {
	proxyWatch.Lock()
	defer proxyWatch.Unlock()
	if proxyWatch.done != nil {
		select {
		case <-proxyWatch.done:
			if proxyWatch.writer != nil {
				_ = proxyWatch.writer.Close()
			}
			proxyWatch.owner = ""
			proxyWatch.writer = nil
			proxyWatch.done = nil
		default:
			return proxyWatch.owner, nil
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	owner := hex.EncodeToString(nonce[:])
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return "", err
	}
	defer reader.Close()
	cmd := exec.Command(exe, "--proxy-watchdog")
	cmd.Stdin = reader
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err = cmd.Start(); err != nil {
		writer.Close()
		return "", err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	if _, err = writer.WriteString(owner); err != nil {
		writer.Close()
		return "", err
	}
	proxyWatch.owner = owner
	proxyWatch.writer = writer
	proxyWatch.done = done
	return owner, nil
}

func RunProxyWatchdog() error {
	var key [32]byte
	if _, err := io.ReadFull(os.Stdin, key[:]); err != nil {
		return err
	}
	if _, err := hex.DecodeString(string(key[:])); err != nil {
		return errors.New("invalid proxy watchdog session")
	}
	var extra [1]byte
	n, err := os.Stdin.Read(extra[:])
	if n != 0 || (err != io.EOF && !errors.Is(err, windows.ERROR_BROKEN_PIPE)) {
		return errors.New("invalid proxy watchdog signal")
	}
	return updateProxy("", "", string(key[:]))
}
