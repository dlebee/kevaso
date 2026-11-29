package openshell

import (
	"golang.org/x/sys/unix"
)

// HostLandlock is this kernel's Landlock ABI (landlock_create_ruleset with
// LANDLOCK_CREATE_RULESET_VERSION) and its release.
func HostLandlock() (int, string, error) {
	var u unix.Utsname
	kernel := "unknown"
	if unix.Uname(&u) == nil {
		kernel = unix.ByteSliceToString(u.Release[:])
	}
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0, kernel, errno
	}
	return int(abi), kernel, nil
}
