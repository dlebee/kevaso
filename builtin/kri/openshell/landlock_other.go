//go:build !linux

package openshell

import "errors"

// HostLandlock is this kernel's Landlock ABI: Linux only.
func HostLandlock() (int, string, error) {
	return 0, "not Linux", errors.New("only Linux has Landlock")
}
