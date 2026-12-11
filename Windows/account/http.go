package account

import (
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

//go:embed avatars/*.jpg
var avatars embed.FS

type input struct {
	ID              string  `json:"id"`
	Identifier      string  `json:"identifier"`
	Password        string  `json:"password"`
	Remember        bool    `json:"remember"`
	ServerURL       string  `json:"serverURL"`
	Username        *string `json:"username"`
	AvatarID        *string `json:"avatarId"`
	CurrentPassword string  `json:"currentPassword"`
	NewPassword     string  `json:"newPassword"`
	NodeID          string  `json:"nodeId"`
	RxDelta         uint64  `json:"rxDelta"`
	TxDelta         uint64  `json:"txDelta"`
	Name            string  `json:"name"`
	URL             string  `json:"url"`
	YAML            string  `json:"yaml"`
	ProxyPort       *int    `json:"proxyPort"`
	ViaProxy        *bool   `json:"viaProxy"`
}

func publicState(s state) map[string]any {
	nodes, subs := []SourceInfo{}, []SourceInfo{}
	for _, entry := range s.catalog() {
		if entry.Kind == "node" {
			nodes = append(nodes, entry.SourceInfo)
		} else {
			subs = append(subs, entry.SourceInfo)
		}
	}
	server := s.ServerURL
	if strings.TrimSpace(server) == "" {
		server = defaultServer
	}
	result := map[string]any{"loggedIn": s.active(), "serverURL": server, "identifier": s.Identifier, "nodes": nodes, "subscriptions": subs, "devices": []device{}, "syncedAt": "", "user": nil, "device": nil}
	if s.active() {
		x := s.Session
		result["user"] = x.User
		result["device"] = x.Device
		result["devices"] = x.Devices
		result["syncedAt"] = x.SyncedAt
	}
	return result
}

func (c *Client) logout(ctx context.Context) (warning string, err error) {
	// Fence any in-flight refresh/sync immediately before waiting for c.write.
	c.sessionGen.Add(1)
	var old *session
	var base string
	storageErr := c.change(func(s *state) error { old = s.Session; base = s.ServerURL; return c.clear(s) })
	if old == nil {
		return "", storageErr
	}
	// Notify the engine before waiting for the remote invalidation. Do not publish this old session again.
	if strings.TrimSpace(base) == "" {
		base = defaultServer
	}
	var result struct{ OK bool }
	err = c.requestWithPolicy(ctx, base, "POST", "auth/logout", old.AccessToken, nil, &result, fallbackFull)
	var p *problem
	if errors.As(err, &p) && p.status == 401 {
		var login loginReply
		if err = c.request(ctx, base, "POST", "auth/refresh", "", map[string]string{"refreshToken": old.RefreshToken}, &login); err == nil && login.valid() && login.Device.ID == old.Device.ID {
			err = c.requestWithPolicy(ctx, base, "POST", "auth/logout", login.AccessToken, nil, &result, fallbackFull)
		}
	}
	if storageErr != nil {
		return "", storageErr
	}
	if err != nil || !result.OK {
		return "本机已退出，控制面尚未确认设备注销。", nil
	}
	return "", nil
}

func (c *Client) Register(mux *http.ServeMux) {
	mux.HandleFunc("/api/account/", c.serve)
}
func writeProblem(w http.ResponseWriter, err error) {
	var p *problem
	if !errors.As(err, &p) {
		p = &problem{500, "storage_error", "无法保存本机账户数据，请检查磁盘权限与空间"}
	}
	w.WriteHeader(p.status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": p})
}

func (c *Client) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	action := strings.TrimPrefix(r.URL.Path, "/api/account/")
	var method string
	switch action {
	case "state", "nodes", "devices", "subscriptions", "avatar":
		method = http.MethodGet
	case "login", "logout", "refresh", "sync", "profile", "password", "devices/revoke", "traffic", "subscriptions/import", "subscriptions/refresh", "subscriptions/rename", "subscriptions/delete":
		method = http.MethodPost
	default:
		writeProblem(w, &problem{404, "not_found", "没有此账户接口"})
		return
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		writeProblem(w, &problem{405, "method_not_allowed", "请求方法不正确"})
		return
	}
	if method == http.MethodGet {
		if action == "avatar" {
			id := r.URL.Query().Get("id")
			if id == "" || !avatarRE.MatchString(id) {
				writeProblem(w, bad("头像编号无效"))
				return
			}
			data, err := avatars.ReadFile("avatars/" + id + ".jpg")
			if err != nil {
				writeProblem(w, err)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"image": "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(data)})
			return
		}
		v := publicState(c.snapshot())
		if action == "state" {
			_ = json.NewEncoder(w).Encode(v)
		} else {
			_ = json.NewEncoder(w).Encode(map[string]any{action: v[action]})
		}
		return
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" {
		writeProblem(w, &problem{415, "unsupported_media_type", "请输入 JSON 数据"})
		return
	}
	limit := int64(32 << 10)
	if action == "subscriptions/import" {
		limit = 6*maxYAML + 1024
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var p *input
	if err := d.Decode(&p); err != nil || p == nil || !errors.Is(d.Decode(new(any)), io.EOF) {
		writeProblem(w, bad("请求数据无效或过大"))
		return
	}
	result := map[string]any{"ok": true}
	var err error
	if action == "login" || action == "logout" {
		c.loginLogout.Lock()
		defer c.loginLogout.Unlock()
	}
	if action == "logout" {
		var warning string
		ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
		defer cancel()
		warning, err = c.logout(ctx)
		if warning != "" {
			result["warning"] = warning
		}
	} else if action == "refresh" {
		err = c.Refresh(r.Context())
	} else {
		err = c.change(func(s *state) error {
			ctx := r.Context()
			switch action {
			case "login":
				return c.login(ctx, s, p.Identifier, p.Password, p.ServerURL, p.Remember)
			case "sync":
				return c.sync(ctx, s)
			case "profile":
				return c.profile(ctx, s, p.Username, p.AvatarID)
			case "password":
				n, err := c.password(ctx, s, p.CurrentPassword, p.NewPassword)
				result["revokedOtherDevices"] = n
				return err
			case "devices/revoke":
				return c.revoke(ctx, s, p.ID)
			case "traffic":
				id := p.NodeID
				if !strings.HasPrefix(id, "node:") {
					id = "node:" + id
				}
				return c.traffic(ctx, s, id, p.RxDelta, p.TxDelta)
			default:
				return c.subscription(ctx, s, action, *p)
			}
		})
	}
	if err != nil {
		writeProblem(w, err)
		return
	}
	_ = json.NewEncoder(w).Encode(result)
}
