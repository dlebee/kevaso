//go:build metal

package e2e

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/sdk/kri"
)

// TestMetalDynamicMemory is dynamic memory on real VMs (research E071). Two cloud-hypervisor
// silos with limits.memory share one host: each boots at its request with a virtio-mem region
// for the rest and grows while its guest uses more, both at once; one is given memory back once
// its guest frees it; with overRequestTTL both are restarted at their request once they have used
// more than it for that long. "stubborn" ignores the power button, so its restart is the forced
// one (its unit stopped after 30 s); "grow" powers off when asked, the clean one.
//
// Listens on nothing outside. Takes about 12 minutes (the TTL is the shortest taken, 5m).
func TestMetalDynamicMemory(t *testing.T) {
	c := metal(t)
	ns := "dynmem"
	c.namespace(ns)
	silos := []string{"grow", "stubborn"}
	for _, name := range silos {
		c.apply(fmt.Sprintf(`apiVersion: kevaso/v1
kind: Silo
metadata: { name: %s, namespace: %s }
spec:
  runtime: cloud-hypervisor
  vm: { image: ubuntu-24.04 }
  resources:
    requests: { cpu: 1, memory: 1Gi }
    limits: { memory: 4Gi }
    overRequestTTL: 5m
  disk: { size: 5Gi }
`, name, ns))
	}
	c.waitRunning(ns, 15*time.Minute, silos...)

	units := map[string]string{}
	for _, name := range silos {
		s := c.silo(ns, name)
		units[name] = cloudhypervisor.NamesFor(kri.ID{Namespace: s.Namespace, Name: s.Name, UID: s.UID}).Unit
		c.expect(name+" boots at its request with room to grow to its limit", c.mustSh("systemctl cat "+units[name]),
			"--memory size=1024M,hotplug_method=virtio-mem,hotplug_size=3072M")
		online, _ := c.in(ns, name, "cat /sys/devices/system/memory/auto_online_blocks")
		c.expect(name+": plugged memory is onlined movable", online, "online_movable")
	}
	// stubborn's guest ignores the power button: only the forced stop ends it.
	if out, code := c.in(ns, "stubborn", `mkdir -p /etc/systemd/logind.conf.d &&
printf '[Login]\nHandlePowerKey=ignore\n' > /etc/systemd/logind.conf.d/kvt-ignore-power.conf &&
systemctl restart systemd-logind`); code != 0 {
		t.Fatalf("making stubborn ignore the power button: exit %d %s", code, out)
	}

	mem := func(name string) *v1.SiloMemory { return c.silo(ns, name).Status.Memory }
	size := func(m *v1.SiloMemory) int64 {
		if m == nil {
			return 0
		}
		b, _ := v1.ParseBytes(m.Size)
		return b
	}
	guestTotal := func(name string) int64 {
		out, _ := c.in(ns, name, "awk '/^MemTotal:/{print $2}' /proc/meminfo")
		kb, _ := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
		return kb << 10
	}
	bootID := func(name string) string {
		out, _ := c.in(ns, name, "cat /proc/sys/kernel/random/boot_id")
		return out
	}
	for _, name := range silos {
		c.eventually(name+": status.memory shows its request", 2*time.Minute, func() (bool, string) {
			m := mem(name)
			return m != nil && m.Size == "1Gi" && m.OverRequestSince == nil, fmt.Sprintf("%+v", m)
		})
	}

	// hold makes the guest hold 1800 MiB, more than its request, 32 MiB every 1.5 s. The agent
	// looks every 15 s and grows a guest to its use plus 512 MiB of headroom, so a guest at 1Gi
	// takes about 34 MiB/s; a program that takes memory faster is OOM-killed in its guest before
	// it has grown (160 MiB/s was). A systemd unit, so it outlives the exec that started it.
	hold := func(name string) {
		t.Helper()
		if out, code := c.in(ns, name, `systemctl stop kvt-hold 2>/dev/null; systemd-run --unit=kvt-hold --collect python3 -c '
import time
b = []
while len(b) < 1800 // 32:
    try:
        b.append(bytearray(b"\x01") * (32 << 20))
    except MemoryError:
        pass
    time.sleep(1.5)
time.sleep(3600)'`); code != 0 {
			t.Fatalf("starting the holder in %s: exit %d %s", name, code, out)
		}
		time.Sleep(10 * time.Second)
		if out, _ := c.in(ns, name, "systemctl is-active kvt-hold"); out != "active" {
			j, _ := c.in(ns, name, "journalctl -u kvt-hold --no-pager -n 30")
			t.Fatalf("the holder in %s is %q:\n%s", name, out, j)
		}
	}
	release := func(name string) { c.in(ns, name, "systemctl stop kvt-hold || true") }

	// Both hold 1800 MiB at once: both are grown to their use plus headroom.
	for _, name := range silos {
		hold(name)
	}
	for _, name := range silos {
		c.eventually(name+" grown past its request", 3*time.Minute, func() (bool, string) {
			m := mem(name)
			return size(m) >= 2304<<20 && m.OverRequestSince != nil, fmt.Sprintf("%+v", m)
		})
		if got := guestTotal(name); got < 2<<30 {
			t.Errorf("%s's guest has %d MiB after growing", name, got>>20)
		}
	}

	// grow frees it: given back down to its request, and no longer over it. stubborn keeps its own.
	release("grow")
	c.eventually("grow given back to its request", 3*time.Minute, func() (bool, string) {
		m := mem("grow")
		return m != nil && m.Size == "1Gi" && m.OverRequestSince == nil, fmt.Sprintf("%+v", m)
	})
	if got := guestTotal("grow"); got > 1100<<20 {
		t.Errorf("grow's guest still has %d MiB after giving it back", got>>20)
	}
	if m := mem("stubborn"); size(m) < 2304<<20 || m.OverRequestSince == nil {
		t.Errorf("stubborn lost its memory while grow gave its own back: %+v", m)
	}

	// Over their request for longer than their overRequestTTL: both restarted at their request.
	hold("grow")
	c.eventually("grow over its request again", 3*time.Minute, func() (bool, string) {
		m := mem("grow")
		return m != nil && m.OverRequestSince != nil, fmt.Sprintf("%+v", m)
	})
	boots := map[string]string{}
	for _, name := range silos {
		boots[name] = bootID(name)
	}
	since := time.Now().Add(-time.Minute)
	for _, name := range []string{"stubborn", "grow"} { // stubborn went over first
		c.eventually(name+" restarted for its memory", 9*time.Minute, func() (bool, string) {
			m := mem(name)
			return m != nil && m.Restarts == 1 && m.LastRestart != nil, fmt.Sprintf("%+v", m)
		})
		c.waitRunning(ns, 10*time.Minute, name)
		c.eventually(name+" running again at its request", 3*time.Minute, func() (bool, string) {
			cur := c.silo(ns, name)
			m := cur.Status.Memory
			return m != nil && m.Size == "1Gi" && meta.IsTrue(cur.Status.Conditions, "Ready"), fmt.Sprintf("%+v", m)
		})
		if got := guestTotal(name); got > 1100<<20 {
			t.Errorf("after its restart %s's guest has %d MiB", name, got>>20)
		}
		if b := bootID(name); b == "" || b == boots[name] {
			t.Errorf("%s's guest did not boot again: boot id %q, before %q", name, b, boots[name])
		}
		if out, _ := c.in(ns, name, "systemctl is-active kvt-hold || true"); out == "active" {
			t.Errorf("the holder in %s survived the restart", name)
		}
	}
	// A guest that powers off ends its VMM itself; only a forced stop has systemd stop the unit
	// ("Stopping …" in its journal).
	stopped := func(name string) bool {
		out := c.mustSh(fmt.Sprintf("journalctl -u %s --since @%d --no-pager -o cat | grep -c '^Stopping ' || true",
			units[name], since.Unix()))
		n, _ := strconv.Atoi(strings.TrimSpace(out))
		return n > 0
	}
	if !stopped("stubborn") {
		t.Errorf("stubborn ignored the power button but its unit was never stopped: no forced stop")
	}
	if stopped("grow") {
		t.Errorf("grow powers off when asked but its unit was stopped: its stop was forced")
	}
	c.expect("the agent said why", c.journal(600), "overRequestTTL 5m")
}
