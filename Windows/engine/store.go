package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"ygvpn/windows/platform"
	"ygvpn/windows/profiles"
)

func (e *Engine) dataPath(prefix, key string) string {
	hash := sha256.Sum256([]byte(key))
	return filepath.Join(e.dir, prefix+"-"+hex.EncodeToString(hash[:])+".bin")
}
func writeSealed(path string, value any) error {
	return platform.WriteSealedJSON(path, value, platform.Seal)
}
func readSealed(path string, value any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	clearText, err := platform.Unseal(raw)
	if err != nil {
		return err
	}
	defer clear(clearText)
	return json.Unmarshal(clearText, value)
}
func (e *Engine) OfflineSelections(profileID string) (map[string]string, error) {
	if !validItem(profileID) {
		return nil, bad("无效的来源 ID")
	}
	choices := make(map[string]string)
	err := readSealed(e.dataPath("selection", profileID), &choices)
	if errors.Is(err, os.ErrNotExist) {
		return choices, nil
	}
	if err != nil || choices == nil {
		return nil, errors.New("读取已保存的代理组选择失败")
	}
	return choices, nil
}

// The parent verifies membership against its selected, compiled profile before saving.
func (e *Engine) SaveOfflineSelection(profileID, group, member string) error {
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	if e.Status().Running {
		return apiError{409, "连接状态已变化，请刷新代理组"}
	}
	e.preferencesMu.Lock()
	defer e.preferencesMu.Unlock()
	_, err := e.saveChoiceAndReturn(profileID, group, member)
	return err
}

func (e *Engine) saveChoiceAndReturn(profileID, group, member string) (map[string]string, error) {
	if !validItem(group) || !validItem(member) {
		return nil, bad("无效的代理组或成员")
	}
	choices, err := e.OfflineSelections(profileID)
	if err != nil {
		return nil, err
	}
	choices[group] = member
	if err = writeSealed(e.dataPath("selection", profileID), choices); err != nil {
		return nil, err
	}
	return choices, nil
}
func (e *Engine) replaySelections(s *session) (pending bool, err error) {
	s.selectMu.Lock()
	defer s.selectMu.Unlock()
	e.preferencesMu.Lock()
	defer e.preferencesMu.Unlock()
	selections, err := e.OfflineSelections(s.profile)
	if err != nil || len(selections) == 0 {
		return false, err
	}
	groups, err := s.control.proxies(s.ctx)
	if err != nil {
		return false, err
	}
	var changedGroups []string
	for group, member := range selections {
		g := groups[group]
		if !strings.EqualFold(g.Type, "Selector") {
			continue
		}
		if !slices.Contains(g.All, member) {
			pending = true
			continue
		}
		if g.Now != member {
			changedGroups = append(changedGroups, group)
		}
	}
	if len(changedGroups) > 0 {
		ids, _ := s.control.groupConnections(s.ctx, changedGroups)
		defer e.changingSelection(s)()
		for _, group := range changedGroups {
			if err := s.control.selectProxy(s.ctx, group, selections[group]); err != nil {
				return false, err
			}
		}
		_ = s.control.closeIDs(s.ctx, ids)
	}
	return pending, nil
}

func (e *Engine) replayWhenProvidersLoad(s *session) {
	for _, delay := range []time.Duration{time.Second, 4 * time.Second, 15 * time.Second} {
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(delay):
		}
		pending, err := e.replaySelections(s)
		if err == nil && !pending {
			return
		}
	}
}

type relayInput struct {
	Host       string `json:"host"`
	User       string `json:"user"`
	Port       int    `json:"port"`
	PrivateKey string `json:"privateKey"`
	KnownHosts string `json:"knownHosts"`
}

func relayKey(host, user string, port int) string {
	if port == 0 {
		port = 22
	}
	return user + "@" + net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port))
}
func (e *Engine) saveRelay(input relayInput) error {
	host, err := validateRelayHost(input.Host)
	if err != nil {
		return err
	}
	if _, err := validateRelayUserPort(input.User, input.Port, false); err != nil {
		return errors.New("无效的 SSH 用户或端口")
	}
	if len(input.PrivateKey) > 128<<10 || !strings.Contains(input.PrivateKey, "PRIVATE KEY-----") || len(input.KnownHosts) > 512<<10 || strings.TrimSpace(input.KnownHosts) == "" {
		return errors.New("需要 SSH 私钥与已核对的 known_hosts")
	}
	return writeSealed(e.dataPath("relay", relayKey(host, input.User, input.Port)), input)
}
func (e *Engine) relayCredentials(dir string, plan *profiles.BridgePlan) (relayConfig, error) {
	host, err := validateRelayHost(plan.Host)
	if err != nil {
		return relayConfig{}, err
	}
	var input relayInput
	err = readSealed(e.dataPath("relay", relayKey(host, plan.User, plan.Port)), &input)
	if err != nil {
		return relayConfig{}, errors.New("请先为此 SSH 用户、主机和端口保存私钥与已核对的 known_hosts")
	}
	cfg := relayConfig{
		Host:           host,
		User:           plan.User,
		Port:           plan.Port,
		IdentityFile:   filepath.Join(dir, "identity"),
		KnownHostsFile: filepath.Join(dir, "known_hosts"),
	}
	if _, _, err = validateRelayConfig(cfg); err != nil {
		return relayConfig{}, err
	}
	if err = os.WriteFile(cfg.IdentityFile, []byte(strings.TrimSpace(input.PrivateKey)+"\n"), 0600); err != nil {
		return relayConfig{}, err
	}
	if err = os.WriteFile(cfg.KnownHostsFile, []byte(strings.TrimSpace(input.KnownHosts)+"\n"), 0600); err != nil {
		return relayConfig{}, err
	}
	return cfg, nil
}

func selectedCacheOwnerToken(profileID, primaryGroup, contentHash string, selections map[string]string) string {
	if profileID == "" {
		return ""
	}
	keys := make([]string, 0, len(selections))
	for k, v := range selections {
		if k != "" && v != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(profileID)
	b.WriteByte('\n')
	b.WriteString(primaryGroup)
	b.WriteByte('\n')
	b.WriteString(contentHash)
	for _, k := range keys {
		b.WriteByte('\n')
		// Valid names cannot contain NUL. Escape '=' on both sides so
		// old unambiguous cache owners keep their original digest.
		b.WriteString(strings.ReplaceAll(k, "=", "\x00"))
		b.WriteByte('=')
		b.WriteString(strings.ReplaceAll(selections[k], "=", "\x00"))
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func reconcileSelectedCache(dir, owner string) error {
	marker := filepath.Join(dir, selectedCacheOwnerFile)
	cache := filepath.Join(dir, mihomoCacheDBFile)
	if owner == "" {
		return errors.Join(removeIfExists(cache), removeIfExists(marker))
	}
	if saved, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(saved)) == owner {
		return nil
	}
	if err := removeIfExists(cache); err != nil {
		return err
	}
	return platform.WritePrivate(marker, strings.NewReader(owner))
}

func seedSessionSelectedCache(cacheDir, sessionDir, owner string) error {
	src := filepath.Join(cacheDir, mihomoCacheDBFile)
	if owner == "" || !regularFile(src) {
		return nil
	}
	return copySelectedCache(src, sessionDir)
}

func copySelectedCache(src, dstDir string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	return platform.WritePrivate(filepath.Join(dstDir, mihomoCacheDBFile), f)
}

func (s *session) persistSelectedCache() {
	s.selectMu.Lock()
	defer s.selectMu.Unlock()
	owner := s.cacheOwner
	if owner == "" || s.cacheDir == "" || s.dir == "" || !regularFile(filepath.Join(s.dir, mihomoCacheDBFile)) {
		return
	}
	marker := filepath.Join(s.cacheDir, selectedCacheOwnerFile)
	old, err := os.ReadFile(marker)
	same := err == nil && string(old) == owner
	// Never leave a new DB paired with the old selection, even on a crash.
	if !same && removeIfExists(marker) != nil {
		return
	}
	if copySelectedCache(filepath.Join(s.dir, mihomoCacheDBFile), s.cacheDir) == nil && !same {
		_ = platform.WritePrivate(marker, strings.NewReader(owner))
	}
}
