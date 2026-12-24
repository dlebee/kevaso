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

// TestMetalDynamicMemory is dynamic memory on a real VM (research E071): a cloud-hypervisor silo
// with limits.memory boots at its request with a virtio-mem region for the rest, grows while its
// guest uses more, is given it back once the guest frees it, and with overRequestTTL is restarted
// at its request once it has used more than its request for that long.
//
// Listens on nothing outside. Takes about 10 minutes (the TTL is the shortest taken, 5m).
func TestMetalDynamicMemory(t *testing.T) {
	c := metal(t)
	ns := "dynmem"
	c.namespace(ns)
	c.apply(fmt.Sprintf(`apiVersion: kevaso/v1
kind: Silo
metadata: { name: grow, namespace: %s }
spec:
  runtime: cloud-hypervisor
  vm: { image: ubuntu-24.04 }
  resources:
    requests: { cpu: 1, memory: 1Gi }
    limits: { memory: 4Gi }
    overRequestTTL: 5m
  disk: { size: 5Gi }
`, ns))
	c.waitRunning(ns, 15*time.Minute, "grow")

	s := c.silo(ns, "grow")
	n := cloudhypervisor.NamesFor(kri.ID{Namespace: s.Namespace, Name: s.Name, UID: s.UID})
	c.expect("it boots at its request with room to grow to its limit", c.mustSh("systemctl cat "+n.Unit),
		"--memory size=1024M,hotplug_method=virtio-mem,hotplug_size=3072M")
	online, _ := c.in(ns, "grow", "cat /sys/devices/system/memory/auto_online_blocks")
	c.expect("plugged memory is onlined movable", online, "online_movable")

	memSize := func() (string, *v1.SiloMemory) {
		m := c.silo(ns, "grow").Status.Memory
		if m == nil {
			return "", nil
		}
		return m.Size, m
	}
	guestTotal := func() int64 {
		out, _ := c.in(ns, "grow", "awk '/^MemTotal:/{print $2}' /proc/meminfo")
		kb, _ := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
		return kb << 10
	}
	c.eventually("status.memory shows its request", 2*time.Minute, func() (bool, string) {
		size, m := memSize()
		return size == "1Gi" && m.OverRequestSince == nil, fmt.Sprintf("%+v", m)
	})

	// The guest holds 1800 MiB: more than its request. It is grown to its use plus headroom.
	hold := func() {
		c.in(ns, "grow", `nohup python3 -c 'import time; b=bytearray(b"\x01")*(1800*2**20); time.sleep(3600)' >/dev/null 2>&1 &`)
	}
	hold()
	c.eventually("grown past its request", 3*time.Minute, func() (bool, string) {
		_, m := memSize()
		if m == nil {
			return false, "no status.memory"
		}
		b, _ := v1.ParseBytes(m.Size)
		return b >= 2304<<20 && m.OverRequestSince != nil, fmt.Sprintf("%+v", m)
	})
	if got := guestTotal(); got < 2<<30 {
		t.Errorf("the guest has %d MiB after growing", got>>20)
	}

	// It frees it: given back down to its request, and no longer over it.
	c.in(ns, "grow", "pkill -f 'bytea[r]ray' || true")
	c.eventually("given back to its request", 3*time.Minute, func() (bool, string) {
		size, m := memSize()
		return size == "1Gi" && m.OverRequestSince == nil, fmt.Sprintf("%+v", m)
	})
	if got := guestTotal(); got > 1100<<20 {
		t.Errorf("the guest still has %d MiB after giving it back", got>>20)
	}

	// Over its request for longer than its overRequestTTL: restarted at its request.
	hold()
	c.eventually("over its request again", 3*time.Minute, func() (bool, string) {
		_, m := memSize()
		return m != nil && m.OverRequestSince != nil, fmt.Sprintf("%+v", m)
	})
	c.eventually("restarted for its memory", 9*time.Minute, func() (bool, string) {
		_, m := memSize()
		return m != nil && m.Restarts == 1 && m.LastRestart != nil, fmt.Sprintf("%+v", m)
	})
	c.waitRunning(ns, 10*time.Minute, "grow")
	c.eventually("running again at its request", 3*time.Minute, func() (bool, string) {
		cur := c.silo(ns, "grow")
		m := cur.Status.Memory
		return m != nil && m.Size == "1Gi" && meta.IsTrue(cur.Status.Conditions, "Ready"), fmt.Sprintf("%+v", m)
	})
	if got := guestTotal(); got > 1100<<20 {
		t.Errorf("after its restart the guest has %d MiB", got>>20)
	}
	if out, _ := c.in(ns, "grow", "pgrep -f 'bytea[r]ray' || echo none"); !strings.Contains(out, "none") {
		t.Errorf("the holder survived the restart: %s", out)
	}
	c.expect("the agent said why", c.journal(400), "overRequestTTL 5m")
}
