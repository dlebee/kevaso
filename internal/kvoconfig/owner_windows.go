//go:build windows

package kvoconfig

import "os"

// On Windows a file's and a socket's owner are in its access list, which the folder under the
// person's profile already limits: nothing more is checked here.
func OwnedFile(os.FileInfo) error { return nil }

func OwnedSocket(string) error { return nil }

// openNoWait opens a FIFO without waiting for a writer.
const openNoWait = 0
