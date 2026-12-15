package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"ygvpn/windows/platform"
)

type apiError struct {
	code int
	msg  string
}

func (e apiError) Error() string { return e.msg }
func bad(msg string) error       { return apiError{400, msg} }
func readJSON(r *http.Request, v any) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return apiError{415, "需要 application/json"}
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return bad("请求字段或 JSON 格式无效")
	}
	if dec.Decode(new(any)) != io.EOF {
		return bad("请求包含多余内容")
	}
	return nil
}
func validItem(name string) bool {
	return name != "" && name != "." && name != ".." && len(name) <= 512 && !strings.ContainsFunc(name, unicode.IsControl)
}

func (e *Engine) Register(mux *http.ServeMux) {
	// The parent authenticates this subtree and rejects cross-origin requests.
	mux.HandleFunc("/api/engine/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		path := strings.TrimPrefix(r.URL.Path, "/api/engine/")
		method := http.MethodGet
		switch path {
		case "status", "stats", "diagnostics", "groups", "proxies", "rules", "providers":
		case "select", "delay", "probe", "providers/refresh", "restore", "relay", "geodata/update":
			method = http.MethodPost
		default:
			w.WriteHeader(404)
			json.NewEncoder(w).Encode(map[string]string{"error": "未知引擎接口"})
			return
		}
		if r.Method != method {
			w.Header().Set("Allow", method)
			w.WriteHeader(405)
			json.NewEncoder(w).Encode(map[string]string{"error": "请求方法错误"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		value, err := e.handle(path, r)
		if err != nil {
			status := 502
			var known apiError
			if errors.As(err, &known) {
				status = known.code
			}
			w.WriteHeader(status)
			value = map[string]string{"error": err.Error()}
		}
		if value == nil {
			value = map[string]bool{"ok": true}
		}
		json.NewEncoder(w).Encode(value)
	})
}
func (e *Engine) handle(path string, r *http.Request) (any, error) {
	switch path {
	case "status", "stats":
		return e.Status(), nil
	case "diagnostics":
		return e.diagnostics(), nil
	case "relay":
		var v relayInput
		if err := readJSON(r, &v); err != nil {
			return nil, err
		}
		return nil, e.saveRelay(v)
	case "restore":
		var input struct{}
		if err := readJSON(r, &input); err != nil {
			return nil, err
		}
		return nil, e.Stop()
	case "geodata/update":
		var input struct{}
		if err := readJSON(r, &input); err != nil {
			return nil, err
		}
		return nil, e.updateGeo(r.Context())
	}
	e.mu.RLock()
	s := e.active
	e.mu.RUnlock()
	if s == nil {
		return nil, apiError{409, "请先连接节点"}
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	unlink := context.AfterFunc(s.ctx, cancel)
	defer unlink()
	switch path {
	case "probe":
		var input struct{}
		if err := readJSON(r, &input); err != nil {
			return nil, err
		}
		if done := e.requestProbe(s, probeRegular); done != nil {
			select {
			case <-done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return e.Status(), nil
	case "groups", "proxies":
		m, err := s.control.proxies(ctx)
		if path == "groups" {
			for name, p := range m {
				if p.Hidden || len(p.All) == 0 {
					delete(m, name)
				}
			}
		}
		return m, err
	case "select":
		var input struct{ Group, Proxy, ProfileID string }
		if err := readJSON(r, &input); err != nil {
			return nil, err
		}
		return nil, e.selectProxy(ctx, input.Group, input.Proxy, input.ProfileID)
	case "delay":
		var input struct {
			Name  string
			Group bool
		}
		if err := readJSON(r, &input); err != nil {
			return nil, err
		}
		if !validItem(input.Name) {
			return nil, bad("无效的代理名")
		}
		value, err := s.control.delay(ctx, input.Name, input.Group)
		return map[string]any{"delay": value}, err
	case "rules":
		var env struct{ Rules []liveRule }
		if err := s.control.get(ctx, "/rules", &env); err != nil {
			return nil, err
		}
		return searchRules(env.Rules, r.URL.Query())
	case "providers":
		var failures map[string]string
		if s.providerErrors != nil {
			failures = s.providerErrors()
		}
		return providerList(ctx, s.control, failures)
	case "providers/refresh":
		var input struct{ Kind, Name string }
		if err := readJSON(r, &input); err != nil {
			return nil, err
		}
		if (input.Kind != "proxies" && input.Kind != "rules") || !validItem(input.Name) {
			return nil, bad("无效的提供者")
		}
		if input.Kind == "proxies" {
			defer e.changingSelection(s)()
		}
		err := s.control.json(ctx, "PUT", "/providers/"+input.Kind+"/"+url.PathEscape(input.Name), nil, nil)
		if s.providerErrors != nil {
			if msg := s.providerErrors()[input.Kind+"/"+input.Name]; msg != "" {
				return nil, errors.New(msg)
			}
		}
		if err == nil && input.Kind == "proxies" {
			_, err = e.replaySelections(s)
		}
		return nil, err
	}
	return nil, apiError{404, "未知引擎接口"}
}

type liveRule struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

func searchRules(rules []liveRule, q url.Values) (any, error) {
	page := 0
	var err error
	if raw := q.Get("page"); raw != "" {
		page, err = strconv.Atoi(raw)
		if err != nil || page < 0 || page > 1000000 {
			return nil, bad("无效页码")
		}
	}
	filter := strings.ToLower(strings.TrimSpace(q.Get("q")))
	if len(filter) > 512 {
		return nil, bad("搜索词太长")
	}
	result := make([]liveRule, 0, 100)
	count := 0
	for _, rule := range rules {
		if filter != "" && !strings.Contains(strings.ToLower(rule.Type+" "+rule.Payload+" "+rule.Proxy), filter) {
			continue
		}
		if count/100 == page {
			result = append(result, rule)
		}
		count++
	}
	return map[string]any{"rules": result, "total": count, "page": page}, nil
}

type provider struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	VehicleType string `json:"vehicleType"`
	RuleCount   int    `json:"ruleCount,omitempty"`
	UpdatedAt   string `json:"updatedAt,omitempty"`
	LastError   string `json:"lastError,omitempty"`
}

func providerList(ctx context.Context, c controller, failures map[string]string) ([]provider, error) {
	out := make([]provider, 0)
	for _, kind := range []string{"proxies", "rules"} {
		var env struct{ Providers map[string]provider }
		if err := c.get(ctx, "/providers/"+kind, &env); err != nil {
			return nil, err
		}
		for name, p := range env.Providers {
			if strings.EqualFold(p.VehicleType, "compatible") {
				continue
			}
			p.Name, p.Kind = name, kind
			p.LastError = failures[kind+"/"+name]
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}
func (e *Engine) diagnostics() any {
	st := e.Status()
	files := map[string]bool{}
	for _, path := range []string{"mihomo.exe", "wintun.dll", "GeoData/country.mmdb", "GeoData/geosite.dat", "GeoData/geoip.metadb"} {
		files[path] = regularFile(filepath.Join(e.assets, path))
	}
	tunText := "未启用"
	if st.TUN {
		tunText = "运行中"
	}
	dnsFlush := platform.LastDNSFlush()
	dnsFlushText := "未触发"
	if !dnsFlush.Supported {
		dnsFlushText = "当前平台不支持"
	} else if dnsFlush.Count > 0 {
		if dnsFlush.LastError != "" {
			dnsFlushText = fmt.Sprintf("已执行 %d 次（最近失败）", dnsFlush.Count)
		} else {
			dnsFlushText = fmt.Sprintf("已执行 %d 次（最近 %s）", dnsFlush.Count, dnsFlush.LastAt.Format("15:04:05"))
		}
	}
	// The shareable report is an allowlist of platform and local numeric state.
	report := fmt.Sprintf("意构加速 · %s/%s\n引擎 %s\n进程提权 %t · TUN %s · 系统代理 %t\nDNS 缓存刷新 %s\n混合 %d · HTTP %d · SOCKS %d\n接收 %d B · 发送 %d B\n延时 %d ms\n核心 %t · Wintun %t\nGeoSite %t · GeoIP %t · MMDB %t", runtime.GOOS, runtime.GOARCH, st.Phase, platform.IsElevated(), tunText, st.SystemProxy, dnsFlushText, st.MixedPort, st.HTTPPort, st.SocksPort, st.RX, st.TX, st.LatencyMS, files["mihomo.exe"], files["wintun.dll"], files["GeoData/geosite.dat"], files["GeoData/geoip.metadb"], files["GeoData/country.mmdb"])
	if st.Running {
		last := "尚未验证"
		if !st.LastVerifiedAt.IsZero() {
			last = st.LastVerifiedAt.Format("2006-01-02 15:04:05 UTC")
		}
		exit := "验证中"
		switch st.Evidence.Reason {
		case "direct_selection":
			exit = "当前策略组选择直连"
		case "route_unknown":
			exit = "策略组的实际出口无法确认"
		case "route_changed":
			exit = "探测期间线路发生变化"
		case "tun_ports_unverified":
			exit = "TUN 的 DNS 或 SOCKS 监听归属未确认"
		case "cache_unconfirmed":
			exit = "核心 DNS 缓存刷新未确认"
		case "controller_unavailable":
			exit = "本地控制器不可用"
		case "exit_verified":
			exit = "通过"
		case "exit_unverified":
			exit = "未通过（仅延迟可用）"
		case "probe_failed":
			exit = "未通过"
		case "network_unavailable":
			exit = "已暂停（网络不可用）"
		case "expired":
			exit = "证据已失效"
		}
		report += fmt.Sprintf("\n出口验证 %s · DNS 验证未知\n上次出口验证 %s", exit, last)
	}
	return map[string]any{"status": st, "files": files, "dnsFlush": dnsFlush, "report": report}
}
