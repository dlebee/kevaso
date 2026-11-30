//go:build !windows

package juicefs

import "syscall"

// unmount2 is umount(2) with no flags: a busy mount fails (EBUSY), it is never lazily detached.
func unmount2(dir string) error { return syscall.Unmount(dir, 0) }
