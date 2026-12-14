// Package platform integrates the local desktop process with Windows.
package platform

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var ErrTUNAuthorization = errors.New("TUN 服务需要重新授权，请点击连接")
var ErrUnsupported = errors.New("Windows desktop integration is unavailable")

type TrayActions struct {
	Show, Connect, Disconnect func()
	// These callbacks only set flags and queue work, in window message order.
	Quit, Suspend, Resume func()
	Stopped               <-chan struct{}
	suspended             bool
}

func validEndpoint(s string) bool {
	host, port, err := net.SplitHostPort(s)
	n, perr := strconv.ParseUint(port, 10, 16)
	return err == nil && net.ParseIP(host).IsLoopback() && perr == nil && n != 0 && port == strconv.FormatUint(n, 10)
}

func validWindowURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "http" && u.User == nil && validEndpoint(u.Host) &&
		!strings.ContainsAny(s, "\\\r\n\x00\t \"")
}

const (
	wmClose           = 0x10
	wmQueryEndSession = 0x11
	wmEndSession      = 0x16
	wmPowerBroadcast  = 0x218
)

func (a *TrayActions) sessionMessage(msg uint32, w uintptr, timeout time.Duration) uintptr {
	switch msg {
	case wmQueryEndSession:
		return 1
	case wmEndSession, wmClose:
		if msg == wmEndSession && w == 0 {
			return 0
		}
		if a.Quit != nil {
			a.Quit()
		}
		// Windows may terminate the process as soon as WM_ENDSESSION returns.
		// Stop is acknowledged before draining workers or closing this window.
		if msg == wmEndSession && a.Stopped != nil {
			select {
			case <-a.Stopped:
			case <-time.After(timeout):
			}
		}
	case wmPowerBroadcast:
		switch w {
		case 4: // PBT_APMSUSPEND
			if !a.suspended && a.Suspend != nil {
				a.Suspend()
			}
			a.suspended = true
		case 6, 7, 0x12: // critical, interactive, automatic
			if (w != 7 || a.suspended) && a.Resume != nil {
				a.Resume()
			}
			a.suspended = false
		}
		return 1
	}
	return 0
}
