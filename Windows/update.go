package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"sync"
	"time"

	"ygvpn/windows/account"
)

var version = "1.0.0"

const (
	releaseDownloadBase = account.DefaultServerURL + "/api/v1/client/release/download/"
	channelURL          = releaseDownloadBase + "YG-VPN-Windows-Channel.zip"

	channelMaxBytes = 131072
)

var (
	channelDirectHTTP = account.NewControlPlaneClient(account.TransportDirect, 10*time.Second, 12*time.Second)
	channelProxyHTTP  = account.NewControlPlaneClient(account.TransportSystemProxy, 12*time.Second, 15*time.Second)
)

type updateInfo struct {
	Available   bool   `json:"available"`
	Version     string `json:"version"`
	Notes       string `json:"notes,omitempty"`
	ForceUpdate bool   `json:"forceUpdate,omitempty"`
}
type updater struct {
	checkMu sync.Mutex
	mu      sync.Mutex
	latest  updateInfo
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
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(z.File) != 1 || z.File[0].Name != "release.json" || z.File[0].UncompressedSize64 > 65536 {
		return updateInfo{}, errors.New("Windows 发布清单无效")
	}
	f, err := z.File[0].Open()
	if err != nil {
		return updateInfo{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(data) > 65536 {
		return updateInfo{}, errors.New("Windows 发布清单超过大小限制或已损坏")
	}
	var m struct {
		Platform, Version, Notes string
		ForceUpdate              bool
		Assets                   map[string]struct {
			SHA256 string
			Size   int64
		}
	}
	if err = json.Unmarshal(data, &m); err != nil || m.Platform != "windows" || !numericVersion.MatchString(m.Version) {
		return updateInfo{}, errors.New("Windows 发布清单平台或版本无效")
	}
	asset := m.Assets[arch]
	hash, err := hex.DecodeString(asset.SHA256)
	if err != nil || len(hash) != 32 || asset.Size < 1 || asset.Size > 512<<20 {
		return updateInfo{}, errors.New("此架构缺少可校验的 Windows 安装包")
	}
	if !newer(m.Version, current) {
		return updateInfo{Version: current}, nil
	}
	return updateInfo{true, m.Version, m.Notes, m.ForceUpdate}, nil
}

func (u *updater) info() updateInfo { u.mu.Lock(); defer u.mu.Unlock(); return u.latest }

func fetchUpdateWithFallback(
	ctx context.Context,
	rawURL string,
	directClient, proxyClient *http.Client,
	targetName string,
	onResponse func(*http.Response) (retryable bool, err error),
) error {
	attempts, err := account.DownloadAttempts(rawURL)
	if err != nil {
		return err
	}
	var lastErr error
	for i, attempt := range attempts {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, attempt.URL, nil)
		if reqErr != nil {
			return reqErr
		}
		req.Header.Set("User-Agent", "YG-VPN/Windows")
		client := directClient
		if attempt.Transport == account.TransportSystemProxy {
			client = proxyClient
		}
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
	var data []byte
	url := fmt.Sprintf("%s?check=%d", channelURL, time.Now().UnixNano())
	err := fetchUpdateWithFallback(ctx, url, channelDirectHTTP, channelProxyHTTP, "意构加速 Windows 更新渠道", func(resp *http.Response) (bool, error) {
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
	u.mu.Lock()
	defer u.mu.Unlock()
	r := u.latest
	if !r.Available || !newer(r.Version, version) {
		return errors.New("请先检查可安装的意构加速 Windows 更新")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return runUpdate(r.Version)
}
