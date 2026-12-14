package main

import (
	"errors"
	"net/http"
	"slices"

	"ygvpn/windows/engine"
	"ygvpn/windows/profiles"
)

// Unspecified controls mean "leave alone". Only an explicit system-proxy
// action can replace another manager; restoring a preference is not consent.
type settingsPatch struct {
	*profiles.Options
	TUN    *bool `json:"tunEnabled"`
	System *bool `json:"systemProxyEnabled"`
}

func (l *library) switchTUN(on bool, live engine.Status) {
	s := &l.Settings
	if on == s.TunEnabled {
		return
	}
	s.TunEnabled = on
	if on {
		l.ReturnToSystemProxy = s.SystemProxyEnabled && (!live.Running || live.SystemProxy)
		s.SystemProxyEnabled = false
		return
	}
	restoreListeners(s)
	s.SystemProxyEnabled = l.ReturnToSystemProxy && hasHTTP(s)
	l.ReturnToSystemProxy = false
}

func hasHTTP(s *profiles.Options) bool { return s.MixedPort > 0 || s.HTTPPort > 0 }

func restoreListeners(s *profiles.Options) {
	s.ProxyEnabled = true
	if !hasHTTP(s) && s.SocksPort == 0 {
		s.MixedPort = profiles.DefaultOptions().MixedPort
	}
}

func (l *library) switchSystem(on bool) {
	s := &l.Settings
	l.ReturnToSystemProxy = false
	s.SystemProxyEnabled = on
	if !on {
		return
	}
	s.TunEnabled = false
	s.ProxyEnabled = true
	if !hasHTTP(s) {
		s.MixedPort = profiles.DefaultOptions().MixedPort
		if s.MixedPort == s.SocksPort {
			s.MixedPort++
		}
	}
}

func (patch settingsPatch) applyMode(next *library, live engine.Status) error {
	if patch.TUN != nil && *patch.TUN {
		if patch.System != nil && *patch.System {
			return errors.New("请在系统代理和 TUN 中选择一种接管方式")
		}
		next.switchTUN(true, live)
	} else if patch.System != nil && *patch.System {
		next.switchSystem(true)
	} else {
		if patch.TUN != nil {
			next.switchTUN(false, live)
		}
		if patch.System != nil {
			next.switchSystem(false)
		}
	}
	return validateOptions(next.Settings)
}

func (d *desktop) settings(r *http.Request) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closing.Load() {
		return errors.New("客户端正在退出")
	}
	next := d.lib
	next.Settings.Rules = slices.Clone(next.Settings.Rules)
	next.Settings.PolicyRules = slices.Clone(next.Settings.PolicyRules)
	patch := settingsPatch{Options: &next.Settings}
	if err := decode(r, &patch); err != nil {
		return err
	}
	if err := patch.applyMode(&next, d.engine.Status()); err != nil {
		return err
	}
	defer d.refreshTray()
	explicit := patch.System != nil && *patch.System
	return d.applyChange(next, true, explicit)
}
