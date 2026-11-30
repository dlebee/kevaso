//go:build e2e

package e2e

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/container"
	"kevaso.com/core/internal/cli/kvo"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/testbed"
)

// TestLocalVolumeClaims is the owner's P2b on a real worker (docker): local volumes are claims
// too. A claim on class local gets a Volume; the first silo using it places its data on its host
// (Volume.status.host), in an engine volume named after the Volume (kvl-VOLUME). The data outlives
// the silo; the next silo on the claim reads it. The Host lists the local Volumes it holds.
// Deleting a claim follows the Volume's reclaimPolicy, which the local class's object sets when the
// Volume is made: Retain (the default) keeps it Released, its data on the host, until a person
// deletes the Volume; Delete removes it. Either way the data goes through the host's agent, and the
// Volume once the host no longer lists it.
//
//	w1  control plane + docker worker
func TestLocalVolumeClaims(t *testing.T) {
	r := newRig(t, 30*time.Minute, map[string]testbed.Spec{
		"w1": {Role: "w1", CPUs: 2, Memory: "3GiB", Disk: "20GiB", Shared: true},
	})
	w1IP := r.ip("w1")
	r.must(kvoadm.Run, "", systemInstall(append(r.sshArgs("w1"),
		"--name", "w1", "--cluster", "e2e", "--api-server", "https://127.0.0.1:6443", "--internal-ip", w1IP, "--worker",
		"--runtime", "docker")...)...)
	useAdminKvo(t, "e2e")

	claim := func(name string) v1.VolumeClaim {
		out, _ := r.kvo("", "get", "volumeclaim", name, "-n", "lc", "-o", "json")
		var cl v1.VolumeClaim
		_ = json.Unmarshal(firstItem(out), &cl)
		return cl
	}
	volume := func(name string) (v1.StorageVolume, bool) {
		out, code := r.kvo("", "get", "volume", name, "-o", "json")
		var vol v1.StorageVolume
		_ = json.Unmarshal(firstItem(out), &vol)
		return vol, code == 0 && vol.Name != ""
	}
	bound := func(name string) string {
		t.Helper()
		r.eventually("claim "+name+" bound", 2*time.Minute, func() (bool, string) {
			cl := claim(name)
			return cl.Status.Phase == v1.ClaimBound && cl.Status.Volume != "", cl.Status.Phase + " " + cl.Status.Message
		})
		return claim(name).Status.Volume
	}
	held := func(vol string) bool {
		out, _ := r.sh("w1", "docker volume inspect "+container.VolumeName(vol)+" >/dev/null 2>&1 && echo there || echo gone")
		return strings.TrimSpace(out) == "there"
	}
	listed := func(vol string) bool {
		out, _ := r.kvo("", "get", "host", "w1", "-o", "json")
		var h v1.Host
		_ = json.Unmarshal(firstItem(out), &h)
		return h.Status.LocalVolumes != nil && slices.Contains(h.Status.LocalVolumes.Held, vol)
	}

	// The class's policy is the Volume's, set when it is made: notes before the local class says
	// Delete (Retain, the default), scratch after.
	r.must(kvo.Run, `apiVersion: kevaso/v1
kind: Namespace
metadata: { name: lc }
---
apiVersion: kevaso/v1
kind: VolumeClaim
metadata: { name: notes, namespace: lc }
spec: { class: local, size: 1Gi }
`, "apply", "-f", "-")
	notesVol := bound("notes")
	r.must(kvo.Run, `apiVersion: kevaso/v1
kind: StorageClass
metadata: { name: local }
spec: { reclaimPolicy: Delete, allowVolumeExpansion: true }
---
apiVersion: kevaso/v1
kind: VolumeClaim
metadata: { name: scratch, namespace: lc }
spec: { class: local, size: 1Gi }
`, "apply", "-f", "-")
	scratchVol := bound("scratch")
	if v, _ := volume(notesVol); v.Reclaim() != v1.ReclaimRetain || v.Status.Host != "" {
		t.Fatalf("notes's Volume before any silo: %+v %+v", v.Spec, v.Status)
	}
	if v, _ := volume(scratchVol); v.Reclaim() != v1.ReclaimDelete {
		t.Fatalf("scratch's Volume: %+v", v.Spec)
	}
	if out, code := r.kvo(`apiVersion: kevaso/v1
kind: Silo
metadata: { name: inline, namespace: lc }
spec:
  runtime: docker
  container: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 256Mi } }
  volumes: [{ name: data, mountPath: /data, size: 1Gi }]
`, "apply", "-f", "-"); code == 0 || !strings.Contains(out, "VolumeClaim") {
		t.Fatalf("a silo with an inline volume: %d %s, want a refusal naming VolumeClaim", code, out)
	}

	pad := func(name string) {
		t.Helper()
		r.must(kvo.Run, `apiVersion: kevaso/v1
kind: Silo
metadata: { name: `+name+`, namespace: lc }
spec:
  runtime: docker
  container: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 256Mi } }
  volumes: [{ name: notes, claim: notes, mountPath: /notes }, { name: scratch, claim: scratch, mountPath: /scratch }]
`, "apply", "-f", "-")
		r.waitRunning("lc", 10*time.Minute, "w1", name)
	}
	gone := func(name string) {
		t.Helper()
		r.must(kvo.Run, "", "delete", "silo", name, "-n", "lc")
		r.eventually(name+" deleted", 3*time.Minute, func() (bool, string) {
			out, code := r.kvo("", "get", "silo", name, "-n", "lc")
			return code != 0, out
		})
	}

	// 1. A silo places both Volumes' data on its host and writes; deleted, the data stays; the
	// next silo on the claims reads it.
	pad("pad")
	if out, code := r.in("lc", "pad", "echo kept > /notes/f && echo temp > /scratch/f && cat /notes/f /scratch/f"); code != 0 || !strings.Contains(out, "kept") {
		t.Fatalf("writing: %d %s", code, out)
	}
	for _, v := range []string{notesVol, scratchVol} {
		if vol, _ := volume(v); vol.Status.Host != "w1" {
			t.Fatalf("Volume %s's data isn't placed on w1: %+v", v, vol.Status)
		}
		if !held(v) {
			t.Fatalf("no engine volume %s on w1", container.VolumeName(v))
		}
		vol := v
		r.eventually("w1 lists "+v, time.Minute, func() (bool, string) { return listed(vol), "" })
	}
	gone("pad")
	if !held(notesVol) || !held(scratchVol) {
		t.Fatal("deleting the silo deleted its claims' local data")
	}
	pad("pad2")
	if out, code := r.in("lc", "pad2", "cat /notes/f /scratch/f"); code != 0 || !strings.Contains(out, "kept") || !strings.Contains(out, "temp") {
		t.Fatalf("a new silo on the same claims: %d %s", code, out)
	}
	t.Log("the local claims' data outlived the silo, and the next silo on them reads it")

	// A claim grows (its class allows it), never shrinks: its Volume, then the claim, have the new
	// capacity once w1 grew it; the silo using it keeps its data.
	growTo := func(size string) (string, int) {
		return r.kvo(`apiVersion: kevaso/v1
kind: VolumeClaim
metadata: { name: notes, namespace: lc }
spec: { class: local, size: `+size+` }
`, "apply", "-f", "-")
	}
	if out, code := growTo("2Gi"); code != 0 {
		t.Fatalf("growing notes: %d %s", code, out)
	}
	r.eventually("notes grown to 2Gi", 3*time.Minute, func() (bool, string) {
		cl := claim("notes")
		vol, _ := volume(notesVol)
		return cl.Status.Capacity == "2Gi" && cl.Status.Resizing == "" && v1.VolumeCapacity(&vol) == "2Gi",
			cl.Status.Capacity + " " + cl.Status.Resizing + " " + vol.Status.Message
	})
	if out, code := growTo("1Gi"); code == 0 || !strings.Contains(out, "can only grow") {
		t.Fatalf("shrinking notes: %d %s, want a refusal", code, out)
	}
	if out, code := r.in("lc", "pad2", "cat /notes/f"); code != 0 || !strings.Contains(out, "kept") {
		t.Fatalf("its data after the grow: %d %s", code, out)
	}
	list, _ := r.kvo("", "get", "volumeclaims", "-n", "lc")
	t.Logf("kvo get volumeclaims after the grow:\n%s", list)
	gone("pad2")

	// A SiloSet's template grows (the owner, unlike a StatefulSet): its instance's claim follows,
	// and the instance keeps running on its data.
	set := func(size string) (string, int) {
		return r.kvo(`apiVersion: kevaso/v1
kind: SiloSet
metadata: { name: grow, namespace: lc }
spec:
  instances: 1
  volumeClaimTemplates: [{ name: data, spec: { class: local, size: `+size+` } }]
  template:
    runtime: docker
    container: { image: ubuntu-24.04 }
    resources: { requests: { cpu: 1, memory: 256Mi } }
    volumes: [{ name: data, claim: data, mountPath: /data }]
`, "apply", "-f", "-")
	}
	if out, code := set("1Gi"); code != 0 {
		t.Fatalf("the SiloSet: %d %s", code, out)
	}
	r.waitRunning("lc", 10*time.Minute, "w1", "grow-0")
	if out, code := r.in("lc", "grow-0", "echo set > /data/f"); code != 0 {
		t.Fatalf("writing in grow-0: %d %s", code, out)
	}
	before := r.silo("lc", "grow-0")
	if out, code := set("2Gi"); code != 0 {
		t.Fatalf("growing the template: %d %s", code, out)
	}
	r.eventually("grow-0's claim grown to 2Gi", 3*time.Minute, func() (bool, string) {
		cl := claim("data-grow-0")
		return cl.Spec.Size == "2Gi" && cl.Status.Capacity == "2Gi" && cl.Status.Resizing == "", cl.Spec.Size + " " + cl.Status.Capacity + " " + cl.Status.Resizing
	})
	if out, code := set("1Gi"); code == 0 || !strings.Contains(out, "can only grow") {
		t.Fatalf("shrinking the template: %d %s, want a refusal", code, out)
	}
	if after := r.silo("lc", "grow-0"); after.UID != before.UID {
		t.Fatal("grow-0 was made again for its claim's grow")
	}
	if out, code := r.in("lc", "grow-0", "cat /data/f"); code != 0 || !strings.Contains(out, "set") {
		t.Fatalf("grow-0's data after the grow: %d %s", code, out)
	}
	r.must(kvo.Run, "", "delete", "siloset", "grow", "-n", "lc")
	r.eventually("grow-0 deleted", 3*time.Minute, func() (bool, string) {
		out, code := r.kvo("", "get", "silo", "grow-0", "-n", "lc")
		return code != 0, out
	})

	// 2. Delete: the claim's Volume, its engine volume, and w1's listing of it go.
	r.must(kvo.Run, "", "delete", "volumeclaim", "scratch", "-n", "lc")
	r.eventually("Delete: scratch's data and Volume gone", 3*time.Minute, func() (bool, string) {
		_, there := volume(scratchVol)
		return !held(scratchVol) && !there && !listed(scratchVol), scratchVol
	})

	// 3. Retain: Released, its data kept on w1, until a person deletes the Volume.
	r.must(kvo.Run, "", "delete", "volumeclaim", "notes", "-n", "lc")
	r.eventually("Retain: notes's Volume Released, its data kept", 3*time.Minute, func() (bool, string) {
		vol, there := volume(notesVol)
		return there && vol.Status.Phase == v1.VolumeReleased && vol.Spec.ClaimRef == nil && held(notesVol), vol.Status.Phase
	})
	list, _ = r.kvo("", "get", "volumes")
	t.Logf("kvo get volumes:\n%s", list)
	r.must(kvo.Run, "", "delete", "volume", notesVol)
	r.eventually("kvo delete volume: its data gone from w1", 3*time.Minute, func() (bool, string) {
		_, there := volume(notesVol)
		return !held(notesVol) && !there, notesVol
	})
	j, _ := r.sh("w1", "journalctl -u kevasod --no-pager | grep \"deleted Volume\" | tail -3")
	expect(t, "w1 says it deleted the data", j, "deleted Volume "+notesVol)
}
