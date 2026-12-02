package tart

import (
	"net/netip"
	"testing"
)

// What the mini's ifconfig showed with one guest behind softnet (its own /29 on bridge100).
const ifconfigOut = `lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	inet 127.0.0.1 netmask 0xff000000
bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.12.20 netmask 0xffffff00 broadcast 192.168.12.255
bridge100: flags=8a63<UP,BROADCAST,SMART,RUNNING,ALLMULTI,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.97.121 netmask 0xfffffff8 broadcast 192.168.97.127
	inet6 fe80::1cf6:4cff:fe65:f764%bridge100 prefixlen 64 scopeid 0x1b
`

func TestBridgeOf(t *testing.T) {
	if i, own, has := bridgeOf(ifconfigOut, netip.MustParseAddr("192.168.97.122")); i != "bridge100" || has || own.String() != "192.168.97.121" {
		t.Fatalf("%q %v %v", i, own, has)
	}
	with := ifconfigOut + "\tinet 169.254.42.1 netmask 0xffffffff\n"
	if i, _, has := bridgeOf(with, netip.MustParseAddr("192.168.97.122")); i != "bridge100" || !has {
		t.Fatalf("with the alias: %q %v", i, has)
	}
	if i, _, _ := bridgeOf(ifconfigOut, netip.MustParseAddr("10.0.0.5")); i != "" {
		t.Fatalf("an address no bridge holds: %q", i)
	}
	for in, want := range map[string]int{"0xfffffff8": 29, "0xffffffff": 32, "0xffffff00": 24, "0xff00ff00": -1, "x": -1} {
		if got := maskBits(in); got != want {
			t.Errorf("%s: %d", in, got)
		}
	}
}
