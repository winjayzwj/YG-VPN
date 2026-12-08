//go:build !windows

package main

import "errors"

func runUpdate(string) error { return errors.New("仅支持 Windows") }
