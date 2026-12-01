//go:build linux

package worker

import (
	"errors"
	"net"
	"syscall"

	"github.com/vishvananda/netlink"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kni"
)

// ensureSandboxIface puts v1.SandboxEndpointAddress on a dummy interface of its own, up: an
// address only this host's processes reach (nothing routes to it, and the firewall drops it from
// anywhere but here).
func ensureSandboxIface() error {
	link, err := netlink.LinkByName(kni.SandboxIface)
	if err != nil {
		d := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: kni.SandboxIface}}
		if err := netlink.LinkAdd(d); err != nil && !errors.Is(err, syscall.EEXIST) {
			return err
		}
		if link, err = netlink.LinkByName(kni.SandboxIface); err != nil {
			return err
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return err
	}
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(v1.SandboxEndpointAddress).To4(), Mask: net.CIDRMask(32, 32)}}
	if err := netlink.AddrAdd(link, addr); err != nil && !errors.Is(err, syscall.EEXIST) {
		return err
	}
	return nil
}
