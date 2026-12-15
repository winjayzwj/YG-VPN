package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"ygvpn/windows/account"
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
	ReturnToSystemProxy bool             `json:"returnToSystemProxy,omitempty"`
	Appearance          string           `json:"appearance,omitempty"`
	Resume              bool             `json:"resume"`
	Schema              int              `json:"schema"`
	ConnectOnLaunch     bool             `json:"connectOnLaunch"`
	AutoReconnect       bool             `json:"autoReconnect"`
	TrayLatency         bool             `json:"trayLatency"`
	AutoSyncOnLaunch    bool             `json:"autoSyncOnLaunch"`
	Selected            string           `json:"selected"`
	Settings            profiles.Options `json:"settings"`
	Entries             []entry          `json:"entries"`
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
	// Legacy clients could persist both flags. Never infer permission to restore WinINet.
	if lib.Settings.TunEnabled && lib.Settings.SystemProxyEnabled {
		lib.Settings.SystemProxyEnabled = false
		lib.ReturnToSystemProxy = false
	}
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
	for i := range l.Entries {
		if l.Entries[i].ID == id {
			return i
		}
	}
	return -1
}

func saveLibrary(path string, lib library) error {
	return account.WriteSealedAtomic(path, lib, platform.Seal)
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
	b, u, h, err := account.DownloadSubscription(ctx, raw, port)
	if err != nil {
		return nil, "", nil, err
	}
	_, params, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	name := displayName(params["filename"])
	if name == "" {
		name = u.Hostname()
	}
	usage := map[string]uint64{}
	for _, item := range strings.Split(h.Get("Subscription-Userinfo"), ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(item), "=")
		if ok && (k == "upload" || k == "download" || k == "total" || k == "expire") {
			if n, e := strconv.ParseUint(strings.TrimSpace(v), 10, 64); e == nil {
				usage[k] = n
			}
		}
	}
	return b, name, usage, nil
}
