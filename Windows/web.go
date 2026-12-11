package main

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
)

//go:embed ui/*.html ui/*.js ui/*.css account/account.js engine/engine.js
var bundled embed.FS

func reply(w http.ResponseWriter, data any, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err != nil {
		w.WriteHeader(400)
		data = map[string]string{"error": err.Error()}
	}
	if data == nil {
		data = map[string]bool{"ok": true}
	}
	_ = json.NewEncoder(w).Encode(data)
}
func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("无效的请求内容或未知字段")
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return errors.New("请求包含多余内容")
	}
	return nil
}

func localHandler(host, token string, api http.Handler) http.Handler {
	staticFS, _ := fs.Sub(bundled, "ui")
	ui := http.FileServer(http.FS(staticFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || !net.ParseIP(ip).IsLoopback() || r.Host != host {
			http.Error(w, "本机地址无效", 403)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			origin := r.Header.Get("Origin")
			sfs := r.Header.Get("Sec-Fetch-Site")
			badFetchSite := sfs != "" && sfs != "same-origin" && sfs != "none"
			if origin != "" && origin != "http://"+host || badFetchSite || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
				http.Error(w, "本机会话认证失败", 401)
				return
			}
			ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
			if r.Method != http.MethodGet && ct != "application/json" {
				http.Error(w, "需要 JSON 请求", 415)
				return
			}
			bodyLimit := int64(256 << 10)
			switch r.URL.Path {
			case "/api/source/import", "/api/source/replace", "/api/source/bulk", "/api/policy/import", "/api/account/subscriptions/import":
				bodyLimit = profileLimit*2 + 1048576
			}
			r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
			api.ServeHTTP(w, r)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			http.Error(w, "method not allowed", 405)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/fonts/") {
			api.ServeHTTP(w, r)
			return
		}
		switch r.URL.Path {
		case "/open":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, `<!doctype html><meta charset="utf-8"><title>意构加速</title><script src="/session.js" defer></script>`)
		case "/session.js":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			io.WriteString(w, `const key=location.hash.slice(1);if(/^[0-9a-f]{64}$/.test(key)){sessionStorage.setItem('yg-session',key)}location.replace('/')`)
		case "/account.js", "/engine.js":
			name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), ".js")
			b, _ := bundled.ReadFile(name + r.URL.Path)
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Write(b)
		default:
			ui.ServeHTTP(w, r)
		}
	})
}
