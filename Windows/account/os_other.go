//go:build !windows

package account

import "runtime"

func osVersion() string { return runtime.GOOS + " (" + runtime.GOARCH + ")" }
