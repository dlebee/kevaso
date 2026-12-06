//go:build metal

package e2e

// The Host firewall's operator openings on real hosts (spec.firewall.allow and .trust, ADR 0015):
// TestHostFirewall's step 5c on the bare-metal pair, with trust added.
//
// Listens on: 9100 and 9101 on machine 2 (a process of the test's own, behind the firewall);
// UDP 4800 between the machines' mesh addresses (the trusted link).

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	v1 "kevaso.com/core/api/v1"
)

const (
	trustLink  = "kvttrust0"
	trustLink1 = "10.77.8.1" // machine 1's end
	trustLink2 = "10.77.8.2" // machine 2's end
)

// TestMetal2FirewallAllow: machine 2 runs listeners of its own on 9100 and 9101, which its host
// firewall drops. An allow of 9100/tcp from this Mac's address (a /32) lets this Mac in and not
// machine 1, leaves 9101 closed, and closes again once the entry goes. A trusted interface (a
// VXLAN between the machines over the mesh, standing in for a private NIC: the OVH machines'
// second NICs have a carrier but share no network) lets machine 1 reach any port of machine 2
// over it, while the public address stays closed, and closes again once the trust goes.
func TestMetal2FirewallAllow(t *testing.T) {
	p := metal2(t)
	c := p.c1
	m2 := p.m2.cfg.ExternalIP
	mac := p.m1.macIP
	for _, port := range []int{9100, 9101} {
		p.c2.mustSh(fmt.Sprintf(`systemctl stop kvt-allow-%[1]d 2>/dev/null || true
systemd-run --unit=kvt-allow-%[1]d python3 -c 'import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", %[1]d)); s.listen()
while True:
  c, _ = s.accept(); c.close()'`, port))
	}
	t.Cleanup(func() {
		_, _ = p.c2.sh("systemctl stop kvt-allow-9100 kvt-allow-9101 2>/dev/null; true")
		setFirewall(p, nil)
	})
	fromMac := func(addr string, port int) bool {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(addr, fmt.Sprint(port)), 3*time.Second)
		if err == nil {
			conn.Close()
		}
		return err == nil
	}
	from := func(m *mt, addr string, port int) bool {
		out, _ := m.sh(fmt.Sprintf("timeout 4 bash -c '</dev/tcp/%s/%d' 2>/dev/null && echo open || echo closed", addr, port))
		return strings.TrimSpace(out) == "open"
	}
	closedHolds := func(what string, reach func() bool) {
		t.Helper()
		c.holds(what, 10*time.Second, func() (bool, string) { return !reach(), "" })
	}

	// Nothing open yet: machine 2's own listener is behind the policy drop.
	closedHolds("before any allow: this Mac doesn't reach 9100", func() bool { return fromMac(m2, 9100) })
	closedHolds("before any allow: machine 1 doesn't reach 9100", func() bool { return from(c, m2, 9100) })

	// allow: 9100/tcp from this Mac's address only.
	setFirewall(p, &v1.HostFirewall{Allow: []v1.FirewallAllow{{Port: "9100", Protocol: "tcp", From: []string{mac + "/32"}}}})
	c.eventually("allow 9100/tcp from this Mac: this Mac reaches it", 2*time.Minute, func() (bool, string) {
		return fromMac(m2, 9100), ""
	})
	closedHolds("allow from this Mac: machine 1 still dropped", func() bool { return from(c, m2, 9100) })
	closedHolds("allow 9100 only: 9101 still dropped for this Mac", func() bool { return fromMac(m2, 9101) })
	setFirewall(p, nil)
	c.eventually("the allow removed: 9100 closed again", 2*time.Minute, func() (bool, string) {
		return !fromMac(m2, 9100), ""
	})

	// trust: an interface of the operator's, here a VXLAN over the mesh.
	a1, a2 := meshAddr(p.c1), meshAddr(p.c2)
	link := func(m *mt, local, remote, mine string) {
		m.mustSh(fmt.Sprintf(`set -e
ip link del %[1]s 2>/dev/null || true
dev=$(ip -4 -o addr show | awk '$4 ~ /^%[2]s\// {print $2; exit}')
ip link add %[1]s type vxlan id 78 local %[2]s remote %[3]s dstport 4800 dev "$dev"
ip addr add %[4]s/30 dev %[1]s
ip link set %[1]s up`, trustLink, local, remote, mine))
	}
	link(p.c1, a1, a2, trustLink1)
	link(p.c2, a2, a1, trustLink2)
	t.Cleanup(func() {
		for _, m := range []*mt{p.c1, p.c2} {
			_, _ = m.sh("ip link del " + trustLink + " 2>/dev/null; true")
		}
	})
	c.eventually("the trusted link answers (ICMP is let in)", time.Minute, func() (bool, string) {
		out, err := c.sh("ping -c1 -W2 " + trustLink2)
		return err == nil, out
	})
	closedHolds("before trust: machine 1 doesn't reach 9100 over "+trustLink, func() bool { return from(c, trustLink2, 9100) })
	setFirewall(p, &v1.HostFirewall{Trust: []string{trustLink}})
	c.eventually("trust "+trustLink+": machine 1 reaches 9100 and 9101 over it (any port)", 2*time.Minute, func() (bool, string) {
		a, b := from(c, trustLink2, 9100), from(c, trustLink2, 9101)
		return a && b, fmt.Sprintf("9100 %v, 9101 %v", a, b)
	})
	closedHolds("trust "+trustLink+" only: this Mac still doesn't reach 9100 on the public address", func() bool { return fromMac(m2, 9100) })
	setFirewall(p, nil)
	c.eventually("the trust removed: machine 1 dropped over "+trustLink+" again", 2*time.Minute, func() (bool, string) {
		return !from(c, trustLink2, 9100), ""
	})
}

// setFirewall sets machine 2's Host spec.firewall to fw (nil: on, nothing extra) through the admin
// kvo, retrying on a conflict (kevasod writes the Host's status as it goes).
func setFirewall(p *pair, fw *v1.HostFirewall) {
	p.t.Helper()
	c := p.c1
	for try := 0; ; try++ {
		h := c.hostNamed(metalHost2)
		h.Spec.Firewall = fw
		b, _ := json.Marshal(h)
		out, code := c.kvo(string(b), "apply", "-f", "-")
		if code == 0 {
			return
		}
		if try >= 9 {
			p.t.Fatalf("host %s: firewall %+v: %s", metalHost2, fw, out)
		}
		time.Sleep(time.Second)
	}
}
