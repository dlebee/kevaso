//go:build unix

package kvoconfig

import (
	"fmt"
	"os"
	"syscall"
)

// OwnedFile is why a file (or folder) in config.d (or kvoadm's clusters.d) isn't taken: another account owns it, or could write it.
// A context there says where kvo talks to a cluster, so only the person may have put it there.
func OwnedFile(fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("another account owns it")
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("other accounts can write it (mode %04o)", fi.Mode().Perm())
	}
	return nil
}

// OwnedSocket is why kvo won't talk to a proxy's socket: it is there but another account's. A
// socket that isn't there is left to the dial, which says the proxy isn't running.
func OwnedSocket(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("its proxy.socket %q belongs to another account", path)
	}
	return nil
}

// openNoWait opens a FIFO without waiting for a writer.
const openNoWait = syscall.O_NONBLOCK
