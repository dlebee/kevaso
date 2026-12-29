//go:build darwin

package client

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerUID is the user id of the process at the other end of a connected Unix socket.
func peerUID(c *net.UnixConn) (int, bool, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, false, err
	}
	var uid int
	var serr error
	if err := rc.Control(func(fd uintptr) {
		var x *unix.Xucred
		if x, serr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED); serr == nil {
			uid = int(x.Uid)
		}
	}); err != nil {
		return 0, false, err
	}
	return uid, true, serr
}
