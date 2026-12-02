//go:build linux

package container

import "unsafe"

func unsafePointer(b *byte) unsafe.Pointer { return unsafe.Pointer(b) } //nolint:gosec // an inotify event in the kernel's own layout
