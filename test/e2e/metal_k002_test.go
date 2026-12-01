//go:build metal

package e2e

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/builtin/kri/container"
	"kevaso.com/core/sdk/kri"
)

// TestMetalBridgeBinding is the network lane's K-002 checks (network.md K2-1 to K2-6) on a real
// kernel and nft: bridge prerouting is default-deny, and each port passes only its own silo's
// address (and MAC where the runtime fixed one), bound from the runtime's state while the silo is
// still in its init steps; a silo can't speak as another, nothing goes out over IPv6, a process on
// the host doesn't reach a silo directly while the host's agent does (kni's hostout: a host is
// never an allowFrom source, 8123b065), and a restart keeps the chain closed.
//
// Listens on nothing outside.
func TestMetalBridgeBinding(t *testing.T) {
	c := metal(t)
	ns := "bind"
	c.namespace(ns)
	initWait := "  init: { steps: [{ name: wait, run: \"sleep 600\" }] }\n"
	c.apply(vmEcho(ns, "a", 8080) + initWait + "---\n" + boxEcho(ns, "b", 8080) + initWait)

	type bound struct{ ip, ip6, mac, tap string }
	var a, b bound
	c.eventually("both silos' state is on the host", 15*time.Minute, func() (bool, string) {
		read := func(path string) (bound, bool) {
			out, err := c.sh("cat " + path + " 2>/dev/null")
			var s struct {
				ID  kri.ID `json:"id"`
				IP  string `json:"ip"`
				IP6 string `json:"ip6"` // on a host with a global IPv6 address: its own, bound too
				MAC string `json:"mac"`
			}
			if err != nil || json.Unmarshal([]byte(out), &s) != nil || s.IP == "" {
				return bound{}, false
			}
			return bound{ip: s.IP, ip6: s.IP6, mac: s.MAC, tap: cloudhypervisor.NamesFor(s.ID).Tap}, true
		}
		sa, sb := c.silo(ns, "a"), c.silo(ns, "b")
		var ok1, ok2 bool
		a, ok1 = read(cloudhypervisor.NamesFor(kri.ID{Namespace: ns, Name: "a", UID: sa.UID}).Dir + "/silo.json")
		b, ok2 = read(container.NamesFor(kri.ID{Namespace: ns, Name: "b", UID: sb.UID}).Dir + "/state.json")
		return ok1 && ok2, fmt.Sprint(a, b)
	})
	t.Logf("a: %+v, b: %+v", a, b)

	// K2-1: nft takes the text, and the bound shapes are there.
	c.expect("K2-1: nft -c takes the baseline file", c.mustSh("nft -c -f /etc/kevaso-silos.nft; echo rc=$?"), "rc=0")
	var chain string
	c.eventually("K2-2: both ports bound while the silos are still in init", 30*time.Second, func() (bool, string) {
		chain = c.mustSh("nft list chain bridge kevaso prerouting 2>&1")
		return strings.Contains(chain, "policy drop") && strings.Contains(chain, "ip saddr "+a.ip+" accept") && strings.Contains(chain, "ip saddr "+b.ip+" accept"), chain
	})
	if a.mac != "" {
		c.expect("K2-1: the microVM's port also checks its MAC", chain, "ether saddr "+a.mac+" ip saddr "+a.ip+" accept")
		arp := false // nft lists the two arp terms in its own order
		for _, l := range strings.Split(chain, "\n") {
			arp = arp || strings.Contains(l, a.tap) && strings.Contains(l, "arp saddr ip "+a.ip) && strings.Contains(l, "arp saddr ether "+a.mac)
		}
		if !arp {
			t.Errorf("K2-1: no ARP rule binding the microVM's address and MAC:\n%s", chain)
		}
	}
	if ip := c.silo(ns, "a").Status.SiloIP; ip != "" {
		t.Errorf("K2-2: a has a silo IP in the API already (%s): not the init case", ip)
	}
	if j := c.mustSh("journalctl -u kevasod --no-pager --since '-20min' | grep -i -E 'nft.*(error|syntax)|could not process' | tail -3 || true"); strings.TrimSpace(j) != "" {
		t.Errorf("K2-1: the real nft refused a ruleset: %s", j)
	}

	// K2-3: b speaking as a is dropped.
	pause := container.NamesFor(kri.ID{Namespace: ns, Name: "b", UID: c.silo(ns, "b").UID}).Pause
	var pid string
	c.eventually("b's pause container runs", 2*time.Minute, func() (bool, string) {
		out, _ := c.sh("docker inspect -f '{{.State.Running}} {{.State.Pid}}' " + pause + " 2>&1")
		f := strings.Fields(out)
		if len(f) == 2 && f[0] == "true" && f[1] != "0" {
			pid = f[1]
			return true, ""
		}
		return false, out
	})
	ns3 := "nsenter -t " + pid + " -n "
	c.mustSh(ns3 + "ip addr add " + a.ip + "/32 dev eth0")
	t.Cleanup(func() { _, _ = c.sh(ns3 + "ip addr del " + a.ip + "/32 dev eth0") })
	spoof, _ := c.sh(ns3 + "curl -s -m 3 --interface " + a.ip + " -o /dev/null -w '%{http_code}' http://169.254.42.1/ 2>&1; echo rc=$?")
	if !strings.Contains(spoof, "rc=28") && !strings.Contains(spoof, "rc=7") {
		t.Errorf("K2-3: b reached the endpoint as a: %q", spoof)
	} else {
		t.Logf("K2-3: b as a gets nothing: %s", strings.TrimSpace(spoof))
	}
	_, _ = c.sh(ns3 + "arping -c 2 -w 3 -s " + a.ip + " -I eth0 " + strings.Join(strings.Split(a.ip, ".")[:3], ".") + ".1 2>&1")
	if neigh := c.mustSh("ip neigh show dev kvbr0 | grep -F '" + a.ip + " ' || true"); b.mac != "" && strings.Contains(neigh, b.mac) {
		t.Errorf("K2-3: the host maps a's address to b's MAC: %s", neigh)
	}

	// K2-4: nothing over IPv6 from a bound port but its own address. Only a's and b's MACs count:
	// on a host with an IPv6 address its other silos are dual-stack, and their neighbours (a silo
	// of an earlier test's, still STALE) are theirs. A silo's own global IPv6 address is bound to
	// its port too (kni.Binding.IP6), so a neighbour at exactly that address is its own traffic.
	foreign6 := func(step string) {
		t.Helper()
		n6 := c.mustSh("ip -6 neigh show dev kvbr0")
		var ours []string
		for _, l := range strings.Split(n6, "\n") {
			f := strings.Fields(l)
			for _, x := range []bound{a, b} {
				if x.mac != "" && strings.Contains(l, x.mac) && (len(f) == 0 || x.ip6 == "" || f[0] != x.ip6) {
					ours = append(ours, strings.TrimSpace(l))
				}
			}
		}
		if len(ours) > 0 {
			t.Errorf("K2-4 (%s): IPv6 neighbours on the bridge from a or b, not their own address: %s", step, strings.Join(ours, "; "))
		} else {
			t.Logf("K2-4 (%s): no IPv6 neighbour from a or b but their own (the bridge has: %q)", step, strings.TrimSpace(n6))
		}
	}
	_, _ = c.sh(ns3 + "ping -6 -c 3 -w 3 -I eth0 ff02::1 2>&1")
	foreign6("a link-local ping from b")

	// K2-5: a process on the host doesn't reach a silo by its address (hostout drops a new
	// connection onto the bridge unless it comes from the agent's cgroup), and the agent does: an
	// exec into the microVM goes through it.
	if out, err := c.sh("ping -c2 -W2 " + a.ip); err == nil {
		t.Errorf("K2-5: a host process reached the microVM directly (hostout should drop it):\n%s", out)
	}
	c.eventually("K2-5: the host's agent reaches the microVM (an exec)", 3*time.Minute, func() (bool, string) {
		out, code := c.in(ns, "a", "echo agent-reaches-it")
		return code == 0 && strings.Contains(out, "agent-reaches-it"), out
	})

	// K2-6: a restart keeps the chain closed.
	c.mustSh("systemctl restart kevasod")
	for i := 0; i < 20; i++ {
		ch, _ := c.sh("nft list chain bridge kevaso prerouting 2>&1")
		if strings.Contains(ch, "type filter hook prerouting") && !strings.Contains(ch, "policy drop") {
			t.Fatalf("K2-6: the chain opened during a restart:\n%s", ch)
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Log("K2-6: policy drop throughout the restart")
	c.eventually("the API is back", 3*time.Minute, func() (bool, string) { out, code := c.kvo("", "get", "hosts"); return code == 0, out })
	foreign6("after the restart")
}
