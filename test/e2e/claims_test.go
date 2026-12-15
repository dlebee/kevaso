//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/cli/kvo"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/testbed"
)

// TestVolumeClaimsOnAProvider is the owner's P2 on a real worker, with the hostdir test provider
// (a mount class: each volume a folder under /srv/hostdir, bind-mounted into the silo). A silo
// names VolumeClaims; their Volumes' data outlives the silo; deleting a claim follows its class's
// reclaimPolicy: Delete removes the folder, Retain keeps it, the Volume Released; a new claim takes
// a Released Volume only by naming it; deleting that Volume deletes its data.
//
//	w1  control plane + docker worker, the provider's node and controller sides
func TestVolumeClaimsOnAProvider(t *testing.T) {
	r := newRig(t, 40*time.Minute, map[string]testbed.Spec{
		"w1": {Role: "w1", CPUs: 2, Memory: "3GiB", Disk: "20GiB", Shared: true},
	})
	w1IP := r.ip("w1")
	r.must(kvoadm.Run, "", systemInstall(append(r.sshArgs("w1"),
		"--name", "w1", "--cluster", "e2e", "--api-server", "https://127.0.0.1:6443", "--internal-ip", w1IP, "--worker",
		"--runtime", "docker")...)...)
	useAdminKvo(t, "e2e")

	// The provider's binary, built here, served on w1 itself (kevasod fetches its sources by URL).
	bin := filepath.Join(t.TempDir(), "hostdir-linux-"+r.arch)
	build := exec.CommandContext(r.ctx, "go", "build", "-o", bin, "kevaso.com/core/test/providers/hostdir")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+r.arch, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build hostdir: %v\n%s", err, out)
	}
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	if out, err := r.sh("w1", "install -d /srv/kvt-src /srv/hostdir"); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if err := r.d.CopyTo(r.ctx, r.machines["w1"], bin, "/tmp/"+filepath.Base(bin)); err != nil {
		t.Fatal(err)
	}
	if out, err := r.sh("w1", "mv /tmp/"+filepath.Base(bin)+" /srv/kvt-src/ && systemd-run --unit=kvt-src python3 -m http.server 8099 --bind 127.0.0.1 --directory /srv/kvt-src"); err != nil {
		t.Fatalf("serving the provider: %v %s", err, out)
	}
	src := "http://127.0.0.1:8099/" + filepath.Base(bin)
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("e2e-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.must(kvo.Run, "", "create", "secret", "hostdir-token", "-n", v1.SystemNamespace, "--from-file", "token="+tok)
	source := `{os: linux, arch: ` + r.arch + `, url: "` + src + `", sha256: "` + sha + `"}`
	r.must(kvo.Run, `apiVersion: kevaso/v1
kind: Provider
metadata: { name: hostdir }
spec:
  version: 0.0.0-test
  drivers: [ksi]
  config: { root: /srv/hostdir }
  nodeSide:
    runtime: process
    needs: { root: true, capabilities: [CAP_SYS_ADMIN], hostMounts: true }
    sources: [`+source+`]
  controllerSide:
    runtime: process
    placement: { on: workers }
    needs: { root: true, capabilities: [CAP_DAC_OVERRIDE, CAP_FOWNER], writePaths: [/srv/hostdir] }
    sources: [`+source+`]
---
apiVersion: kevaso/v1
kind: StorageClass
metadata: { name: hostdir }
spec: { provider: hostdir, driver: hostdir, reclaimPolicy: Delete, parameters: { token: { secretRef: { name: hostdir-token, key: token } } } }
---
apiVersion: kevaso/v1
kind: StorageClass
metadata: { name: hostdir-keep }
spec: { provider: hostdir, driver: hostdir, parameters: { token: { secretRef: { name: hostdir-token, key: token } } } }
`, "apply", "-f", "-")
	r.eventually("w1 mounts the hostdir driver", 10*time.Minute, func() (bool, string) {
		out, _ := r.kvo("", "get", "host", "w1", "-o", "json")
		var h v1.Host
		if json.Unmarshal(firstItem(out), &h) != nil {
			return false, out
		}
		return slices.Contains(h.Status.MountDrivers, "hostdir/hostdir"), strings.Join(h.Status.MountDrivers, ",")
	})

	r.must(kvo.Run, `apiVersion: kevaso/v1
kind: Namespace
metadata: { name: vc }
---
apiVersion: kevaso/v1
kind: VolumeClaim
metadata: { name: notes, namespace: vc }
spec: { class: hostdir-keep, size: 1Gi }
---
apiVersion: kevaso/v1
kind: VolumeClaim
metadata: { name: scratch, namespace: vc }
spec: { class: hostdir, size: 1Gi }
`, "apply", "-f", "-")
	claim := func(name string) v1.VolumeClaim {
		out, _ := r.kvo("", "get", "volumeclaim", name, "-n", "vc", "-o", "json")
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
	for _, n := range []string{"notes", "scratch"} {
		r.eventually("claim "+n+" bound", 2*time.Minute, func() (bool, string) {
			cl := claim(n)
			return cl.Status.Phase == v1.ClaimBound && cl.Status.Volume != "", cl.Status.Phase + " " + cl.Status.Message
		})
	}
	notesVol, scratchVol := claim("notes").Status.Volume, claim("scratch").Status.Volume
	folder := func(cl v1.VolumeClaim) string { return "/srv/hostdir/volumes/" + cl.UID + "/" + cl.Name }
	notesDir, scratchDir := folder(claim("notes")), folder(claim("scratch"))
	exists := func(dir string) bool {
		out, _ := r.sh("w1", "test -d "+dir+" && echo there || echo gone")
		return strings.TrimSpace(out) == "there"
	}

	pad := func(name, claims string) {
		t.Helper()
		r.must(kvo.Run, `apiVersion: kevaso/v1
kind: Silo
metadata: { name: `+name+`, namespace: vc }
spec:
  runtime: docker
  container: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 256Mi } }
  volumes: [`+claims+`]
`, "apply", "-f", "-")
		r.waitRunning("vc", 10*time.Minute, "w1", name)
	}
	gone := func(name string) {
		t.Helper()
		r.must(kvo.Run, "", "delete", "silo", name, "-n", "vc")
		r.eventually(name+" deleted", 3*time.Minute, func() (bool, string) {
			out, code := r.kvo("", "get", "silo", name, "-n", "vc")
			return code != 0, out
		})
	}

	// 1. A silo writes to both; deleted, its claims' data stays; another silo reads it.
	pad("pad", `{ name: notes, claim: notes, mountPath: /notes }, { name: scratch, claim: scratch, mountPath: /scratch }`)
	if out, code := r.in("vc", "pad", "echo kept > /notes/f && echo temp > /scratch/f && cat /notes/f /scratch/f"); code != 0 || !strings.Contains(out, "kept") {
		t.Fatalf("writing: %d %s", code, out)
	}
	if !exists(notesDir) || !exists(scratchDir) {
		t.Fatalf("the claims' folders aren't on w1: %s %s", notesDir, scratchDir)
	}
	gone("pad")
	if !exists(notesDir) || !exists(scratchDir) {
		t.Fatal("deleting the silo deleted its claims' data")
	}
	pad("pad2", `{ name: notes, claim: notes, mountPath: /notes }, { name: scratch, claim: scratch, mountPath: /scratch }`)
	if out, code := r.in("vc", "pad2", "cat /notes/f /scratch/f"); code != 0 || !strings.Contains(out, "kept") || !strings.Contains(out, "temp") {
		t.Fatalf("a new silo on the same claims: %d %s", code, out)
	}
	t.Log("the claims' data outlived the silo, and the next silo on them reads it")
	gone("pad2")

	// 2. Delete: the claim's Volume and its data go.
	r.must(kvo.Run, "", "delete", "volumeclaim", "scratch", "-n", "vc")
	r.eventually("Delete: scratch's folder and Volume gone", 3*time.Minute, func() (bool, string) {
		_, there := volume(scratchVol)
		return !exists(scratchDir) && !there, scratchDir
	})

	// 3. Retain: the Volume is Released, its data kept; a new claim takes it only by naming it.
	r.must(kvo.Run, "", "delete", "volumeclaim", "notes", "-n", "vc")
	r.eventually("Retain: notes's Volume Released, its folder kept", 3*time.Minute, func() (bool, string) {
		vol, there := volume(notesVol)
		return there && vol.Status.Phase == v1.VolumeReleased && vol.Spec.ClaimRef == nil && exists(notesDir), vol.Status.Phase
	})
	list, _ := r.kvo("", "get", "volumes")
	t.Logf("kvo get volumes:\n%s", list)
	r.must(kvo.Run, `apiVersion: kevaso/v1
kind: VolumeClaim
metadata: { name: again, namespace: vc }
spec: { class: hostdir-keep, size: 1Gi, volume: `+notesVol+` }
`, "apply", "-f", "-")
	r.eventually("the claim naming the Released Volume takes it", 2*time.Minute, func() (bool, string) {
		cl := claim("again")
		return cl.Status.Phase == v1.ClaimBound && cl.Status.Volume == notesVol, cl.Status.Phase + " " + cl.Status.Message
	})
	pad("pad3", `{ name: notes, claim: again, mountPath: /notes }`)
	if out, code := r.in("vc", "pad3", "cat /notes/f"); code != 0 || !strings.Contains(out, "kept") {
		t.Fatalf("the Released data, taken again: %d %s", code, out)
	}
	t.Log("a claim that names the Released Volume takes it, its data with it")
	gone("pad3")
	r.must(kvo.Run, "", "delete", "volumeclaim", "again", "-n", "vc")
	r.eventually("Released again", 3*time.Minute, func() (bool, string) {
		vol, there := volume(notesVol)
		return there && vol.Status.Phase == v1.VolumeReleased, vol.Status.Phase
	})
	r.must(kvo.Run, "", "delete", "volume", notesVol)
	r.eventually("kvo delete volume: its data gone", 3*time.Minute, func() (bool, string) {
		_, there := volume(notesVol)
		return !exists(notesDir) && !there, notesDir
	})
}

// firstItem is the one object kvo get -o json printed (or the first of a list).
func firstItem(out string) []byte {
	if items := jsonItems(out); len(items) > 0 {
		return items[0]
	}
	return nil
}
