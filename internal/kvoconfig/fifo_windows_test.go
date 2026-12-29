//go:build windows

package kvoconfig

import "errors"

func mkfifo(string) error { return errors.New("no FIFOs") }
