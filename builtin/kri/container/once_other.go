//go:build !linux

package container

import "errors"

// watchFirstRead: read-once files are a Linux host's (container silos run on Linux workers).
func watchFirstRead(p string, _ func()) error {
	return errors.New("read-once " + p + ": only a Linux host can watch for a file's first read")
}
