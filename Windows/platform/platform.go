// Package platform integrates the local desktop process with Windows.
package platform

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

var ErrUnsupported = errors.New("Windows desktop integration is unavailable")

type TrayActions struct {
	Show, Connect, Disconnect, Quit func()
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
