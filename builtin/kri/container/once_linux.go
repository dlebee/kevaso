//go:build linux

package container

import (
	"fmt"
	"sync"

	"golang.org/x/sys/unix"
)

// watchFirstRead watches p with inotify and calls gone at its first read (IN_ACCESS, or a close
// with nothing written: a reader that opened it and gave up counts too). The watch ends with it,
// and when p is removed or replaced (a stop wipes it; the next start writes it again).
func watchFirstRead(p string, gone func()) error {
	if !claimWatch(p) {
		return nil
	}
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	if err != nil {
		releaseWatch(p)
		return fmt.Errorf("read-once %s: inotify: %w", p, err)
	}
	mask := uint32(unix.IN_ACCESS | unix.IN_CLOSE_NOWRITE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF)
	if _, err := unix.InotifyAddWatch(fd, p, mask); err != nil {
		_ = unix.Close(fd)
		releaseWatch(p)
		return fmt.Errorf("read-once %s: watch: %w", p, err)
	}
	go func() {
		defer releaseWatch(p)
		defer func() { _ = unix.Close(fd) }()
		buf := make([]byte, 64*(unix.SizeofInotifyEvent+unix.NAME_MAX+1))
		for {
			n, err := unix.Read(fd, buf)
			if err != nil {
				if err == unix.EINTR {
					continue
				}
				return
			}
			for off := 0; off+unix.SizeofInotifyEvent <= n; {
				ev := (*unix.InotifyEvent)(unsafePointer(&buf[off]))
				off += unix.SizeofInotifyEvent + int(ev.Len)
				switch {
				case ev.Mask&(unix.IN_ACCESS|unix.IN_CLOSE_NOWRITE) != 0:
					gone()
					return
				case ev.Mask&(unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_IGNORED) != 0:
					return // removed or replaced: whoever wrote it again watches it again
				}
			}
		}
	}()
	return nil
}

// watched are the paths with a watch now.
var (
	watchedMu sync.Mutex
	watched   = map[string]bool{}
)

// claimWatch reports whether p has no watch yet, and records one.
func claimWatch(p string) bool {
	watchedMu.Lock()
	defer watchedMu.Unlock()
	if watched[p] {
		return false
	}
	watched[p] = true
	return true
}

func releaseWatch(p string) {
	watchedMu.Lock()
	delete(watched, p)
	watchedMu.Unlock()
}
