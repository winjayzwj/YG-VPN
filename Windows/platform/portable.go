//go:build !windows

package platform

import "context"

type Tray struct{}

func AcquireInstance(func()) (func(), bool, error) { return func() {}, true, nil }
func StartTray(TrayActions) (*Tray, error)         { return &Tray{}, nil }
func (*Tray) Close()                               {}
func (*Tray) SetStatus(string, bool)               {}
func (*Tray) Notify(string, string) error          { return ErrUnsupported }
func IsElevated() bool                             { return false }
func Seal([]byte) ([]byte, error)                  { return nil, ErrUnsupported }
func Unseal([]byte) ([]byte, error)                { return nil, ErrUnsupported }
func ApplyProxy(string, ...int) error              { return ErrUnsupported }
func RestoreProxy() error                          { return nil }
func GetAutostart() bool                           { return false }
func SetAutostart(bool) error                      { return ErrUnsupported }
func OpenWindow(string) error                      { return ErrUnsupported }
func RequestTUNElevation() error                   { return ErrUnsupported }

type TUNSession struct{}

func (*TUNSession) Close() error          { return nil }
func (*TUNSession) Done() <-chan struct{} { return nil }
func StartTUN(context.Context, int, []string, int, TUNPolicy) (*TUNSession, error) {
	return nil, ErrUnsupported
}
func TUNInterface() (string, error) { return "", ErrUnsupported }
func RunTUNService() error          { return ErrUnsupported }
