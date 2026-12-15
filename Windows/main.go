package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"ygvpn/windows/platform"
)

type launchInfo struct{ Host, Token string }

func (d *desktop) openFile(ctx context.Context, path string) error {
	p, err := fileInput(path)
	if err != nil {
		return err
	}
	_, err = d.editSource(ctx, "import", p)
	return err
}

func fileInput(path string) (sourceInput, error) {
	var p sourceInput
	switch strings.ToLower(filepath.Ext(path)) {
	case ".conf", ".ygnode", ".yaml", ".yml":
	default:
		return p, errors.New("仅支持 .conf、.ygnode 和 Clash YAML")
	}
	f, err := os.Open(path)
	if err != nil {
		return p, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return p, errors.New("请选择本地配置文件")
	}
	b, err := io.ReadAll(io.LimitReader(f, profileLimit+1))
	if err != nil || len(b) > profileLimit {
		return p, errors.New("配置文件超过 16 MiB 或无法读取")
	}
	return sourceInput{Name: strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)), Content: string(b)}, nil
}

func importInRunningApp(dir, arg string) error {
	p, err := fileInput(arg)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(dir, "window.dpapi"))
	if err != nil {
		return err
	}
	b, err = platform.Unseal(b)
	if err != nil {
		return err
	}
	var v launchInfo
	err = json.Unmarshal(b, &v)
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(v.Host)
	if err != nil || host != "127.0.0.1" || len(v.Token) != 64 {
		return errors.New("无效的本机会话")
	}
	b, err = json.Marshal(p)
	if err != nil {
		return err
	}
	req, err := http.NewRequest("POST", "http://"+v.Host+"/api/source/import", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+v.Token)
	req.Header.Set("Content-Type", "application/json")
	c := http.Client{Transport: &http.Transport{}, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer c.CloseIdleConnections()
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		var m struct{ Error string }
		json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&m)
		return fmt.Errorf("导入失败 (%d) %s", resp.StatusCode, m.Error)
	}
	return nil
}

func run() error {
	if len(os.Args) == 2 && os.Args[1] == "--proxy-watchdog" {
		return platform.RunProxyWatchdog()
	}
	if len(os.Args) == 2 && os.Args[1] == "--tun-service" {
		return platform.RunTUNService()
	}
	if runtime.GOOS != "windows" {
		return errors.New("意构加速 Windows 版需要 Windows 10 或 11")
	}
	if len(os.Args) > 2 {
		return errors.New("请单独打开一份配置文件")
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	dir = filepath.Join(dir, "YG VPN")
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	show := make(chan struct{}, 1)
	queueShow := func() {
		select {
		case show <- struct{}{}:
		default:
		}
	}
	release, primary, err := platform.AcquireInstance(queueShow)
	if err != nil {
		return err
	}
	if !primary {
		if len(os.Args) == 2 {
			return importInRunningApp(dir, os.Args[1])
		}
		return nil
	}
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var exit shutdown
	d, err := newDesktop(dir, filepath.Join(filepath.Dir(exe), "assets"), func() { exit.begin(nil) })
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	var token [32]byte
	if _, err = rand.Read(token[:]); err != nil {
		return err
	}
	v := launchInfo{ln.Addr().String(), hex.EncodeToString(token[:])}
	info, _ := json.Marshal(v)
	cipher, err := platform.Seal(info)
	if err != nil {
		return err
	}
	infoPath := filepath.Join(dir, "window.dpapi")
	if err = os.WriteFile(infoPath, cipher, 0600); err != nil {
		return err
	}
	defer os.Remove(infoPath)
	mux := http.NewServeMux()
	d.register(mux)
	server := http.Server{
		Handler:           localHandler(v.Host, v.Token, d.whileRunning(mux)),
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16384,
	}
	d.engine.SetStatsCallback(func(id string, rx, tx int64) { owner, _ := d.billingID.Load().(string); d.usage.add(owner, id, rx, tx) })
	resume := len(os.Args) == 1 && (d.lib.ConnectOnLaunch || d.lib.Resume)
	d.wantConnection = resume && d.lib.Selected != ""
	if d.lib.Resume {
		next := d.lib
		next.Resume = false
		if err := d.apply(next, false); err != nil {
			return err
		}
	}
	exit = shutdown{closing: &d.closing, cancel: cancel, stop: d.stopConnection, stopped: make(chan struct{})}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	go func() {
		select {
		case <-signals:
			d.quit()
		case <-ctx.Done():
		}
	}()

	actions := d.trayActions(queueShow, platform.RequestTUNElevation)
	actions.Stopped = exit.stopped
	d.mu.Lock()
	tray, err := platform.StartTray(actions)
	d.tray = tray
	d.mu.Unlock()
	if err != nil {
		return err
	}
	defer tray.Close()
	unsubscribe, watchErr := platform.WatchNetwork(d.signalNetwork, d.engine.MarkNetworkEvent)
	d.notify("网络变更监听不可用，保留定时检查", watchErr)
	reconcile := d.guardAction(d.reconcile)
	d.account.SetOnSourcesChanged(reconcile)
	reconcile()
	if len(os.Args) == 2 && !d.closing.Load() {
		d.notify("导入配置", d.openFile(ctx, os.Args[1]))
	}
	var background sync.WaitGroup
	background.Add(3)
	go func() { defer background.Done(); d.maintain(ctx) }()
	go func() { defer background.Done(); d.checkUpdates(ctx) }()
	go func() { defer background.Done(); d.monitorConnection(ctx, resume) }()
	go func() {
		if err := server.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			exit.begin(err)
		}
	}()
	bridge := nativeBridge{session: v, handler: server.Handler, desktop: d}
	var window nativeWindow
	queueShow()
	for !d.closing.Load() {
		select {
		case <-ctx.Done():
		case <-show:
			if !d.closing.Load() {
				d.notify("打开窗口失败", window.show(ctx, filepath.Dir(exe), bridge, d.notify))
			}
		}
	}

	closing, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	return exit.wait(closing, func() {
		if unsubscribe != nil {
			unsubscribe()
		}
		d.account.SetOnSourcesChanged(nil)
		if err := server.Shutdown(closing); err != nil {
			server.Close()
		}
		background.Wait()
		d.flush(closing)
		if window.done != nil {
			select {
			case <-window.done:
			case <-closing.Done():
			}
		}
	})
}

func (d *desktop) checkUpdates(ctx context.Context) {
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	for {
		r, err := d.updater.check(ctx)
		if err == nil && r.Available && ctx.Err() == nil && d.tray != nil {
			_ = d.tray.Notify("意构加速可更新", "Windows "+r.Version)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if !errors.Is(err, context.DeadlineExceeded) && (len(os.Args) != 2 || (os.Args[1] != "--tun-service" && os.Args[1] != "--proxy-watchdog")) {
			showError(err.Error())
		}
		os.Exit(1)
	}
}
