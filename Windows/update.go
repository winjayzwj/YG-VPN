package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"ygvpn/windows/account"
)

var version = "1.0.0"

const (
	releaseDownloadBase = account.DefaultServerURL + "/api/v1/client/release/download/"
	channelURL          = releaseDownloadBase + "YG-VPN-Windows-Channel.zip"

	channelMaxBytes = 131072
)

var (
	channelDirectHTTP     = account.NewControlPlaneClient(account.TransportDirect, 10*time.Second, 12*time.Second)
	channelProxyHTTP      = account.NewControlPlaneClient(account.TransportSystemProxy, 12*time.Second, 15*time.Second)
	channelLocalProxyHTTP = account.NewControlPlaneClient(account.TransportLocalProxy, 12*time.Second, 15*time.Second)
)

type updateInfo struct {
	Available   bool   `json:"available"`
	Version     string `json:"version"`
	Notes       string `json:"notes,omitempty"`
	ForceUpdate bool   `json:"forceUpdate,omitempty"`
}
type updater struct {
	checkMu            sync.Mutex
	mu                 sync.Mutex
	localProxyMu       sync.RWMutex
	localProxyProvider func() string
	installing         atomic.Bool
	latest             updateInfo
}

func (u *updater) setLocalProxyProvider(fn func() string) {
	u.localProxyMu.Lock()
	u.localProxyProvider = fn
	u.localProxyMu.Unlock()
}

func (u *updater) localProxyURL() string {
	u.localProxyMu.RLock()
	fn := u.localProxyProvider
	u.localProxyMu.RUnlock()
	if fn == nil {
		return ""
	}
	return strings.TrimSpace(fn())
}

var numericVersion = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$`)

func newer(a, b string) bool {
	x, y := numericVersion.FindStringSubmatch(a), numericVersion.FindStringSubmatch(b)
	if x == nil || y == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		left, _ := strconv.Atoi(x[i])
		right, _ := strconv.Atoi(y[i])
		if left != right {
			return left > right
		}
	}
	return false
}

func readChannel(b []byte, current, arch string) (updateInfo, error) {
	// Match maintenance.ps1's single-entry directory, including its exact end offset.
	if len(b) < 22 || len(b) > channelMaxBytes {
		return updateInfo{}, errors.New("Windows 发布清单无效")
	}
	end := b[len(b)-22:]
	size, offset := binary.LittleEndian.Uint32(end[12:]), binary.LittleEndian.Uint32(end[16:])
	if !bytes.Equal(end[:12], []byte{'P', 'K', 5, 6, 0, 0, 0, 0, 1, 0, 1, 0}) || size > 65535 || uint64(offset)+uint64(size) != uint64(len(b)-22) || binary.LittleEndian.Uint16(end[20:]) != 0 {
		return updateInfo{}, errors.New("Windows 发布清单目录无效")
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(z.File) != 1 || z.File[0].Name != "release.json" || z.File[0].UncompressedSize64 >= 65536 {
		return updateInfo{}, errors.New("Windows 发布清单无效")
	}
	f, err := z.File[0].Open()
	if err != nil {
		return updateInfo{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 65536))
	if err != nil || len(data) >= 65536 || !utf8.Valid(data) {
		return updateInfo{}, errors.New("Windows 发布清单超过大小限制或已损坏")
	}
	var m struct {
		Platform, Version string
		Notes             *string
		ForceUpdate       *bool
		Assets            map[string]struct {
			SHA256 string
			Size   int64
		}
	}
	if err = json.Unmarshal(data, &m); err != nil || m.Platform != "windows" || m.Notes == nil || m.ForceUpdate == nil || !numericVersion.MatchString(m.Version) {
		return updateInfo{}, errors.New("Windows 发布清单平台或版本无效")
	}
	if arch != "amd64" && arch != "arm64" {
		return updateInfo{}, errors.New("不支持的 Windows 架构")
	}
	for _, cpu := range []string{"amd64", "arm64"} {
		asset := m.Assets[cpu]
		hash, err := hex.DecodeString(asset.SHA256)
		if err != nil || len(hash) != 32 || asset.Size < 1 || asset.Size > 512<<20 {
			return updateInfo{}, fmt.Errorf("缺少可校验的 Windows %s 安装包", cpu)
		}
	}
	if !newer(m.Version, current) {
		return updateInfo{Version: current}, nil
	}
	return updateInfo{true, m.Version, *m.Notes, *m.ForceUpdate}, nil
}

func (u *updater) info() updateInfo { u.mu.Lock(); defer u.mu.Unlock(); return u.latest }

func fetchUpdateWithFallback(
	ctx context.Context,
	rawURL string,
	localProxy string,
	directClient, proxyClient, localProxyClient *http.Client,
	targetName string,
	onResponse func(*http.Response) (retryable bool, err error),
) error {
	attempts, err := account.DownloadAttemptsWithLocalProxy(rawURL, localProxy)
	if err != nil {
		return err
	}
	var lastErr error
	for i, attempt := range attempts {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		reqCtx := ctx
		client := directClient
		switch attempt.Transport {
		case account.TransportSystemProxy:
			client = proxyClient
		case account.TransportLocalProxy:
			if localProxyClient == nil {
				continue
			}
			client = localProxyClient
			reqCtx = account.WithLocalProxy(ctx, attempt.ProxyURL)
		}
		req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodGet, attempt.URL, nil)
		if reqErr != nil {
			return reqErr
		}
		req.Header.Set("User-Agent", "YG-VPN/Windows")
		resp, doErr := client.Do(req)
		if doErr != nil {
			lastErr = doErr
			if i+1 < len(attempts) && account.IsControlPlaneFallbackError(ctx, doErr) {
				continue
			}
			break
		}
		retryable, handleErr := onResponse(resp)
		_ = resp.Body.Close()
		if handleErr == nil {
			return nil
		}
		if retryable {
			lastErr = handleErr
			if i+1 < len(attempts) && account.IsControlPlaneFallbackError(ctx, handleErr) {
				continue
			}
			break
		}
		return handleErr
	}
	return errors.New(account.ControlPlaneNetworkErrorMessage(ctx, lastErr, targetName))
}

func (u *updater) check(ctx context.Context) (updateInfo, error) {
	u.checkMu.Lock()
	defer u.checkMu.Unlock()
	// An invalid or withdrawn channel must revoke the earlier install permission.
	u.mu.Lock()
	u.latest = updateInfo{}
	u.mu.Unlock()
	var data []byte
	url := fmt.Sprintf("%s?check=%d", channelURL, time.Now().UnixNano())
	err := fetchUpdateWithFallback(ctx, url, u.localProxyURL(), channelDirectHTTP, channelProxyHTTP, channelLocalProxyHTTP, "意构加速 Windows 更新渠道", func(resp *http.Response) (bool, error) {
		if resp.StatusCode == http.StatusNotFound {
			return false, errors.New("尚未发布意构加速 Windows 更新清单")
		}
		if resp.StatusCode != http.StatusOK {
			return false, fmt.Errorf("意构加速 Windows 更新渠道返回 HTTP %d", resp.StatusCode)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, channelMaxBytes+1))
		if readErr != nil {
			return true, readErr
		}
		if len(body) > channelMaxBytes {
			return false, errors.New("意构加速更新清单超过大小限制")
		}
		data = body
		return false, nil
	})
	if err != nil {
		return updateInfo{}, err
	}
	r, err := readChannel(data, version, runtime.GOARCH)
	if err == nil {
		u.mu.Lock()
		u.latest = r
		u.mu.Unlock()
	}
	return r, err
}

func (u *updater) install(ctx context.Context) error {
	if !u.installing.CompareAndSwap(false, true) {
		return errors.New("更新正在进行中")
	}
	u.mu.Lock()
	r := u.latest
	u.mu.Unlock()
	if !r.Available || !newer(r.Version, version) {
		u.installing.Store(false)
		return errors.New("请先检查可安装的意构加速 Windows 更新")
	}
	if err := ctx.Err(); err != nil {
		u.installing.Store(false)
		return err
	}
	if err := runUpdate(r.Version); err != nil {
		u.installing.Store(false)
		return err
	}
	return nil
}
