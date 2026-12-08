package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"ygvpn/windows/platform"
	"ygvpn/windows/profiles"
)

const profileLimit = 16 << 20

type entry struct {
	Groups    []string          `json:"groups,omitempty"`
	BatchID   string            `json:"batchID,omitempty"`
	BatchName string            `json:"batchName,omitempty"`
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Kind      string            `json:"kind"`
	URL       string            `json:"url,omitempty"`
	Data      string            `json:"content"`
	ViaProxy  bool              `json:"viaProxy,omitempty"`
	Updated   time.Time         `json:"updatedAt"`
	Usage     map[string]uint64 `json:"usage,omitempty"`
}

type library struct {
	Resume           bool             `json:"resume"`
	Schema           int              `json:"schema"`
	ConnectOnLaunch  bool             `json:"connectOnLaunch"`
	AutoReconnect    bool             `json:"autoReconnect"`
	TrayLatency      bool             `json:"trayLatency"`
	AutoSyncOnLaunch bool             `json:"autoSyncOnLaunch"`
	Selected         string           `json:"selected"`
	Settings         profiles.Options `json:"settings"`
	Entries          []entry          `json:"entries"`
}

func readLibrary(path string) (library, error) {
	lib := library{Schema: 1, AutoSyncOnLaunch: true, AutoReconnect: true, Settings: profiles.DefaultOptions()}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return lib, nil
	}
	if err != nil {
		return lib, err
	}
	b, err = platform.Unseal(b)
	if err != nil {
		return lib, fmt.Errorf("无法解密节点库: %w", err)
	}
	defer clear(b)
	err = json.Unmarshal(b, &lib)
	if err == nil && lib.Schema != 1 {
		err = errors.New("无法读取此版本的节点库")
	}
	return lib, err
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "local:" + hex.EncodeToString(b[:]), nil
}

func (l library) index(id string) int {
	for i, v := range l.Entries {
		if v.ID == id {
			return i
		}
	}
	return -1
}

func saveLibrary(path string, lib library) error {
	b, err := json.Marshal(lib)
	if err != nil {
		return err
	}
	defer clear(b)
	protected, err := platform.Seal(b)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "library-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(protected)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func displayName(raw string) string {
	clean := []rune(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, raw))
	return strings.TrimSpace(string(clean[:min(80, len(clean))]))
}

func fetchSubscription(ctx context.Context, raw string, port int) ([]byte, string, map[string]uint64, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
		return nil, "", nil, errors.New("订阅地址须为 HTTP 或 HTTPS")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if port > 0 {
		transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port)})
	}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 || req.URL.User != nil || via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return errors.New("无效的订阅重定向")
		}
		req.Header.Del("Referer")
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return nil, "", nil, errors.New("订阅地址无效")
	}
	req.Header.Set("User-Agent", "clash-verge/v2.0.0 mihomo/1.19")
	req.Header.Set("Accept", "application/yaml, text/yaml, text/plain, */*")
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", nil, errors.New("无法获取订阅，请检查地址或代理")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", nil, fmt.Errorf("订阅服务器返回 HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, profileLimit+1))
	if err != nil || len(b) == 0 || len(b) > profileLimit {
		return nil, "", nil, errors.New("订阅为空、超过 16 MiB 或读取失败")
	}
	_, params, _ := mime.ParseMediaType(resp.Header.Get("Content-Disposition"))
	name := displayName(params["filename"])
	if name == "" {
		name = u.Hostname()
	}
	usage := map[string]uint64{}
	for _, item := range strings.Split(resp.Header.Get("Subscription-Userinfo"), ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(item), "=")
		if ok && (k == "upload" || k == "download" || k == "total" || k == "expire") {
			if n, e := strconv.ParseUint(strings.TrimSpace(v), 10, 64); e == nil {
				usage[k] = n
			}
		}
	}
	return b, name, usage, nil
}
