package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxGeoBytes = 256 << 20

func validateGeo(path, name string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	minSize := int64(512 << 10)
	if name == "country.mmdb" {
		minSize = 64 << 10
	}
	if st.Size() < minSize || st.Size() > maxGeoBytes {
		return errors.New("GeoData 文件大小无效")
	}
	switch name {
	case "geosite.dat":
		var b [1]byte
		if _, err = io.ReadFull(f, b[:]); err == nil && b[0] == 10 {
			return nil
		}
	case "geoip.metadb", "country.mmdb":
		n := min(st.Size(), 128<<10)
		data := make([]byte, n)
		if _, err = f.ReadAt(data, st.Size()-n); err == nil && bytes.Contains(data, []byte("\xab\xcd\xefMaxMind.com")) {
			return nil
		}
	}
	return errors.New("GeoData 格式无效")
}
func (e *Engine) updateGeo(ctx context.Context) error {
	if !e.updateMu.TryLock() {
		return apiError{409, "GeoData 正在更新"}
	}
	defer e.updateMu.Unlock()
	stage, err := os.MkdirTemp(e.dir, "geo-staging-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	transport := &http.Transport{}
	e.mu.RLock()
	s := e.active
	e.mu.RUnlock()
	if s != nil && s.probe > 0 {
		p, _ := url.Parse("http://" + loopback(s.probe))
		transport.Proxy = http.ProxyURL(p)
		transport.DialContext = s.control.dialContext()
	}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 90 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		host := strings.ToLower(r.URL.Hostname())
		if len(via) > 5 || r.URL.Scheme != "https" || (host != "github.com" && !strings.HasSuffix(host, ".githubusercontent.com")) {
			return errors.New("无效的 GeoData 下载地址")
		}
		return nil
	}}
	for _, name := range []string{"geosite.dat", "geoip.metadb", "country.mmdb"} {
		req, err := http.NewRequestWithContext(ctx, "GET", "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/"+name, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("无法下载 %s", name)
		}
		if resp.StatusCode != 200 || resp.ContentLength > maxGeoBytes {
			resp.Body.Close()
			return fmt.Errorf("下载 %s 失败，HTTP %d", name, resp.StatusCode)
		}
		path := filepath.Join(stage, name)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			resp.Body.Close()
			return err
		}
		_, copyErr := io.Copy(f, io.LimitReader(resp.Body, maxGeoBytes+1))
		err = errors.Join(copyErr, f.Close(), resp.Body.Close())
		if err != nil {
			return err
		}
		if err = validateGeo(path, name); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	e.geoMu.Lock()
	defer e.geoMu.Unlock()
	dest, previous := filepath.Join(e.dir, "GeoData"), filepath.Join(e.dir, "GeoData.previous")
	if _, err = os.Stat(dest); err == nil {
		if err = os.RemoveAll(previous); err != nil {
			return err
		}
		if err = os.Rename(dest, previous); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = os.Rename(stage, dest); err != nil {
		return err
	}
	return os.RemoveAll(previous)
}
