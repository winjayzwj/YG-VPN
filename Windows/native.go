package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"time"

	"ygvpn/windows/engine"
	"ygvpn/windows/platform"
)

// The GUI inherits two anonymous pipes. It never needs the loopback bearer,
// a copy of window.dpapi or credentials on its command line.
type nativeRequest struct {
	Action string          `json:"action"`
	Body   json.RawMessage `json:"body"`
}

type nativeBridge struct {
	session launchInfo
	handler http.Handler
	desktop *desktop
}

func (b nativeBridge) handle(ctx context.Context, input nativeRequest) (json.RawMessage, error) {
	method := http.MethodPost
	switch input.Action {
	case "state", "pulse":
		return b.desktop.nativeState(input.Action == "state")
	case "engine/diagnostics", "engine/groups", "preview":
		method = http.MethodGet
	case "connect", "disconnect", "reconnect", "settings", "preferences", "autostart", "elevate",
		"source/import", "source/select", "source/probe", "source/refresh",
		"engine/probe", "engine/select", "preview/select", "account/login", "account/sync", "account/logout",
		"update/check", "update/install", "quit":
	case "file":
		var file struct{ Path string }
		if json.Unmarshal(input.Body, &file) != nil || !filepath.IsAbs(file.Path) {
			return nil, errors.New("请选择本地配置文件")
		}
		return json.RawMessage(`{"ok":true}`), b.desktop.openFile(ctx, file.Path)
	case "advanced":
		return json.RawMessage(`{"ok":true}`), platform.OpenWindow("http://" + b.session.Host + "/open#" + b.session.Token)
	default:
		return nil, errors.New("不支持的窗口操作")
	}

	// Dispatch in process through the very same auth, size and schema checks as
	// the browser. A recorder captures the response without another listener.
	req, err := http.NewRequestWithContext(ctx, method, "http://"+b.session.Host+"/api/"+input.Action, bytes.NewReader(input.Body))
	if err != nil {
		return nil, err
	}
	req.RemoteAddr = "127.0.0.1:0"
	req.Header.Set("Authorization", "Bearer "+b.session.Token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	b.handler.ServeHTTP(w, req)
	if !json.Valid(w.Body.Bytes()) {
		return nil, errors.New("本机服务拒绝了窗口请求")
	}
	return w.Body.Bytes(), nil
}

func (b nativeBridge) respond(ctx context.Context, req nativeRequest, enc *json.Encoder) error {
	data, err := b.handle(ctx, req)
	if err != nil {
		return enc.Encode(map[string]string{"error": err.Error()})
	}
	return enc.Encode(data)
}

// Only a read-only probe can be preempted. Join its reply before the next write.
func (b nativeBridge) serve(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), 256<<10)
	enc := json.NewEncoder(out)
	var finish func() error
	for scanner.Scan() {
		if finish != nil {
			if err := finish(); err != nil {
				return err
			}
			finish = nil
		}
		var req nativeRequest
		if json.Unmarshal(scanner.Bytes(), &req) != nil || ctx.Err() != nil {
			return errors.New("窗口会话已中断")
		}
		if req.Action == "source/probe" {
			job, cancel := context.WithCancel(ctx)
			done := make(chan error, 1)
			go func() { done <- b.respond(job, req, enc) }()
			finish = func() error { cancel(); return <-done }
		} else if err := b.respond(ctx, req, enc); err != nil {
			return err
		}
	}
	if finish != nil {
		return errors.Join(scanner.Err(), finish())
	}
	return scanner.Err()
}

// Owned by the main loop. Closing the GPUI window leaves the tray alive.
type nativeWindow struct {
	pid  uint32
	done chan struct{}
}

func (w *nativeWindow) show(ctx context.Context, dir string, bridge nativeBridge, notify func(string, error)) error {
	if w.done != nil {
		select {
		case <-w.done:
		default:
			platform.ActivateNativeWindow(w.pid)
			return nil
		}
	}
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "yg-desktop.exe"))
	cmd.Dir = dir
	input, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		return err
	}
	if err = cmd.Start(); err != nil {
		input.Close()
		output.Close()
		return err
	}
	done := make(chan struct{})
	w.pid, w.done = uint32(cmd.Process.Pid), done
	go func() {
		defer close(done)
		serveErr := bridge.serve(ctx, output, input)
		input.Close()
		if serveErr != nil {
			_ = cmd.Process.Kill()
		}
		waitErr := cmd.Wait()
		if ctx.Err() == nil && (serveErr != nil || waitErr != nil) {
			notify("意构加速", errors.New("原生窗口意外退出，请从托盘重新打开"))
		}
	}()
	return nil
}

type nativePulse struct {
	Traffic  engine.Status `json:"traffic"`
	Elapsed  int64         `json:"elapsed"`
	Selected string        `json:"selected"`
	Wanted   bool          `json:"wanted"`
}

// Frequent traffic samples must not enumerate the library, traverse rules, or query the registry.
func (d *desktop) nativeState(full bool) (json.RawMessage, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.connectionStatus()
	var elapsed int64
	if st.Running && !st.StartedAt.IsZero() {
		elapsed = max(0, int64(time.Since(st.StartedAt)/time.Second))
	}
	if !full {
		return json.Marshal(nativePulse{st, elapsed, d.lib.Selected, d.wantConnection})
	}
	state := map[string]any{"traffic": st, "elapsed": elapsed, "selected": d.lib.Selected, "wanted": d.wantConnection}
	opts := d.lib.Settings
	opts.Rules = nil
	opts.PolicyRules = nil
	state["settings"] = opts
	state["sources"] = d.list()
	state["autoSyncOnLaunch"] = d.lib.AutoSyncOnLaunch
	state["connectOnLaunch"] = d.lib.ConnectOnLaunch
	state["autoReconnect"] = d.lib.AutoReconnect
	state["trayLatency"] = d.lib.TrayLatency
	state["autostart"] = platform.GetAutostart()
	state["appearance"] = d.lib.Appearance
	state["update"] = d.updater.info()
	state["version"] = version
	state["username"], state["avatar"], state["identifier"], state["loggedIn"] = d.account.DesktopIdentity()
	return json.Marshal(state)
}
