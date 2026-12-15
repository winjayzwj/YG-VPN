//go:build !windows

package platform

import "context"

type Tray struct{}

func AcquireInstance(func()) (func(), bool, error)            { return func() {}, true, nil }
func StartTray(TrayActions) (*Tray, error)                    { return &Tray{}, nil }
func (*Tray) Close()                                          {}
func (*Tray) SetStatus(string, bool)                          {}
func (*Tray) Notify(string, string) error                     { return ErrUnsupported }
func IsElevated() bool                                        { return false }
func Seal([]byte) ([]byte, error)                             { return nil, ErrUnsupported }
func Unseal([]byte) ([]byte, error)                           { return nil, ErrUnsupported }
func CaptureProxyConsent() *ProxyConsent                      { return &ProxyConsent{} }
func SystemProxyPorts() ([]int, error)                        { return nil, nil }
func (*ProxyLease) Apply(string, *ProxyConsent, ...int) error { return ErrUnsupported }
func (l *ProxyLease) BlockAuto() error                        { l.yield(); return nil }
func (*ProxyLease) Relinquish(string) error                   { return nil }
func (*ProxyLease) Restore() error                            { return nil }
func ProxyChanges(context.Context) <-chan struct{}            { return nil }
func ProxyActive(string) (bool, error)                        { return false, ErrUnsupported }
func RecoverStartupProxy() (ProxyLease, error)                { return ProxyLease{}, nil }
func RestoreProxy() error                                     { return nil }
func GetAutostart() bool                                      { return false }
func SetAutostart(bool) error                                 { return ErrUnsupported }
func OpenWindow(string) error                                 { return ErrUnsupported }
func RequestTUNElevation() error                              { return ErrUnsupported }

type TUNSession struct{}

func (*TUNSession) Close() error          { return nil }
func (*TUNSession) Done() <-chan struct{} { return nil }
func StartTUN(context.Context, int, []string, int, TUNPolicy) (*TUNSession, error) {
	return nil, ErrUnsupported
}
func CheckTUNService() error                { return ErrUnsupported }
func TUNInterface() (string, uint64, error) { return "", 0, ErrUnsupported }
func RunTUNService() error                  { return ErrUnsupported }

func ActivateNativeWindow(uint32)                 {}
func WatchNetwork(func(), func()) (func(), error) { return func() {}, ErrUnsupported }

func readPaths() (networkPaths, error) { return nil, ErrUnsupported }
