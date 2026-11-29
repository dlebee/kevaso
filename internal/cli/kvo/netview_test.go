package kvo

import (
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// Every host is given a ULA /64, but only one with an external IPv6 puts its silos on it. describe
// showed the /64 on an IPv4-only host (and "Silo IPv6: -" for its silos); it judges by the
// external IPv6 now.
func TestHostSubnetsAndSiloIPv6(t *testing.T) {
	host := func(ext6, sub, sub6 string) *v1.Host {
		h := &v1.Host{ObjectMeta: meta.ObjectMeta{Name: "w1"}}
		h.Spec.ExternalIPv6 = ext6
		h.Status.Network.SiloSubnet, h.Status.Network.SiloSubnetIPv6 = sub, sub6
		return h
	}
	cases := []struct {
		name         string
		h            *v1.Host
		subnets, six string
	}{
		{"not on the mesh", host("", "", ""), "- (not on the mesh yet)", "none: host w1 has no external IPv6 (IPv4 only)"},
		{"not on the mesh, a ULA already", host("", "", "fd12:3456:789a:3::/64"), "- (not on the mesh yet)", "none: host w1 has no external IPv6 (IPv4 only)"},
		{"IPv4 only with a ULA", host("", "10.64.3.0/24", "fd12:3456:789a:3::/64"), "10.64.3.0/24 (no IPv6)", "none: host w1 has no external IPv6 (IPv4 only)"},
		{"both families", host("2001:db8::5", "10.64.3.0/24", "fd12:3456:789a:3::/64"), "10.64.3.0/24, fd12:3456:789a:3::/64", "-"},
	}
	for _, c := range cases {
		if got := hostSubnets(c.h); got != c.subnets {
			t.Errorf("%s: subnets %q, want %q", c.name, got, c.subnets)
		}
		s := &v1.Silo{}
		s.Status.Host = "w1"
		if got := siloIPv6Line(s, &netEnv{hosts: []*v1.Host{c.h}}); got != c.six {
			t.Errorf("%s: silo IPv6 %q, want %q", c.name, got, c.six)
		}
	}
}
