//go:build e2e

package e2e

import (
	"strings"
	"testing"
	"time"

	"kevaso.com/core/builtin/kri/container"
	"kevaso.com/core/internal/cli/kvo"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/testbed"
)

// TestLocalVolumeReclaim is the local class's reclaimPolicy on a real worker (docker): deleting a
// silo releases its local volume. With no local StorageClass object (Retain, the default) the
// volume, its data with it, stays on the host; with a local StorageClass saying Delete, it goes.
// The silo's own files (its container) go either way.
//
//	w1  control plane + docker worker
func TestLocalVolumeReclaim(t *testing.T) {
	r := newRig(t, 30*time.Minute, map[string]testbed.Spec{
		"w1": {Role: "w1", CPUs: 2, Memory: "3GiB", Disk: "20GiB", Shared: true},
	})
	w1IP := r.ip("w1")
	r.must(kvoadm.Run, "", systemInstall(append(r.sshArgs("w1"),
		"--name", "w1", "--cluster", "e2e", "--api-server", "https://127.0.0.1:6443", "--internal-ip", w1IP, "--worker",
		"--runtime", "docker")...)...)
	useAdminKvo(t, "e2e")
	r.must(kvo.Run, `apiVersion: kevaso/v1
kind: Namespace
metadata: { name: rc }
`, "apply", "-f", "-")

	silo := func(name string) string {
		return `apiVersion: kevaso/v1
kind: Silo
metadata: { name: ` + name + `, namespace: rc }
spec:
  runtime: docker
  container: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 256Mi } }
  volumes: [{ name: data, mountPath: /data }]
`
	}
	// deleted makes a silo with a local volume, writes into it, deletes the silo, and returns the
	// engine volume's name once nothing of the silo's container is left.
	deleted := func(name string) string {
		t.Helper()
		r.must(kvo.Run, silo(name), "apply", "-f", "-")
		r.waitRunning("rc", 10*time.Minute, "w1", name)
		if out, code := r.in("rc", name, "echo kept-"+name+" > /data/f && cat /data/f"); code != 0 || !strings.Contains(out, "kept-"+name) {
			t.Fatalf("%s: writing to its volume: %d %s", name, code, out)
		}
		s := r.silo("rc", name)
		id := kri.ID{Namespace: "rc", Name: name, UID: s.UID}
		vol, main := container.VolumeName(id, "data"), container.NamesFor(id).Main
		if out, err := r.sh("w1", "docker volume inspect "+vol+" >/dev/null && echo there"); err != nil || !strings.Contains(out, "there") {
			t.Fatalf("%s: its engine volume %s isn't there: %v %s", name, vol, err, out)
		}
		r.must(kvo.Run, "", "delete", "silo", name, "-n", "rc")
		r.eventually(name+": its container is gone", 3*time.Minute, func() (bool, string) {
			out, _ := r.sh("w1", "docker inspect "+main+" >/dev/null 2>&1 && echo there || echo gone")
			return strings.TrimSpace(out) == "gone", out
		})
		r.eventually(name+": the silo is gone from the API", time.Minute, func() (bool, string) {
			out, code := r.kvo("", "get", "silo", name, "-n", "rc")
			return code != 0, out
		})
		return vol
	}

	// 1. Retain, the default (no local StorageClass object): the volume and its data stay.
	kept := deleted("retained")
	time.Sleep(10 * time.Second) // the agent's next looks
	out, err := r.sh("w1", "cat \"$(docker volume inspect -f '{{.Mountpoint}}' "+kept+")/f\"")
	if err != nil || !strings.Contains(out, "kept-retained") {
		t.Fatalf("Retain: the deleted silo's local volume or its data is gone: %v %s", err, out)
	}
	t.Logf("Retain: %s kept on w1 with its data after the silo was deleted", kept)
	j, _ := r.sh("w1", "journalctl -u kevasod --no-pager | grep 'its local volumes stay' | tail -2")
	expect(t, "w1 says why the volume stays", j, "the local class's reclaimPolicy is Retain")

	// 2. A local StorageClass saying Delete: the next deleted silo's volume goes.
	r.must(kvo.Run, `apiVersion: kevaso/v1
kind: StorageClass
metadata: { name: local }
spec: { reclaimPolicy: Delete }
`, "apply", "-f", "-")
	gone := deleted("deleted")
	r.eventually("Delete: the deleted silo's local volume is removed", 2*time.Minute, func() (bool, string) {
		out, _ := r.sh("w1", "docker volume inspect "+gone+" >/dev/null 2>&1 && echo there || echo gone")
		return strings.TrimSpace(out) == "gone", out
	})
	// The one kept before stays: a policy applies when a volume is released, not after.
	if out, err := r.sh("w1", "docker volume inspect "+kept+" >/dev/null && echo there"); err != nil || !strings.Contains(out, "there") {
		t.Errorf("the volume retained earlier went when the policy changed: %v %s", err, out)
	}
}
