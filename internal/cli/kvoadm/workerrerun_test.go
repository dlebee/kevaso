package kvoadm

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/store"
)

// On the bare-metal Intel, worker install run again to add docker found the volume group its
// first run had put in /var/lib/kevaso-storage.img and wrote a unit with no --loop-storage: the
// pool was there until a reboot, when nothing would attach the file again. A worker whose volume
// group is in Kevaso's file keeps naming it.
func TestWorkerInstallAgainKeepsTheStorageFile(t *testing.T) {
	facts := map[string]string{"os_id": "ubuntu", "kvm": "yes", "kernel": "6.8.0", "vg": "yes", "loop_file": "64G", "disk_free_gib": "400"}
	o, _ := parseWorkerInstall([]string{"--host", "intel=ubuntu@203.0.113.30", "--kevasod", "/k", "--runtime", "cloud-hypervisor", "--runtime", "docker"})
	var out bytes.Buffer
	if _, err := planWorker(&o, facts, true, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if o.LoopStorage != "64G" || o.StorageDevice != "" {
		t.Fatalf("again on a worker with its storage file: loop %q device %q, want the file (64G)", o.LoopStorage, o.StorageDevice)
	}
	if !strings.Contains(WorkerUnit(o, "https://203.0.113.1:6443"), "--loop-storage /var/lib/kevaso-storage.img --loop-size 64G") {
		t.Fatalf("the unit:\n%s", WorkerUnit(o, "https://203.0.113.1:6443"))
	}
	if !strings.Contains(out.String(), "a 'kevaso' volume group in its 64G file (/var/lib/kevaso-storage.img)") {
		t.Fatalf("detection printed:\n%s", out.String())
	}
	// A volume group of the owner's (a disk, no file of Kevaso's): nothing to name, as before.
	o, _ = parseWorkerInstall([]string{"--host", "intel=ubuntu@203.0.113.30", "--kevasod", "/k", "--runtime", "cloud-hypervisor"})
	delete(facts, "loop_file")
	if _, err := planWorker(&o, facts, true, strings.NewReader(""), &out); err != nil || o.LoopStorage != "" || o.StorageDevice != "" {
		t.Fatalf("a volume group on a disk: loop %q device %q %v", o.LoopStorage, o.StorageDevice, err)
	}
}

// The same rerun left the Host listing only cloud-hypervisor, though its unit ran docker too:
// registering found the Host there and changed nothing. Backups and restores read the runtimes
// from it. The runtimes are this run's; the labels people set stay.
func TestWorkerInstallAgainUpdatesTheHostsRuntimes(t *testing.T) {
	ctx := context.Background()
	srv, _ := apiserver.New(store.NewMemory(0), clock.Real{})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c := client.New(ts.URL)
	h := &v1.Host{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Host"}, ObjectMeta: meta.ObjectMeta{Name: "intel", Labels: map[string]string{"site": "intel"}},
		Spec: v1.HostSpec{InternalIP: "203.0.113.30", Components: v1.HostComponents{Worker: &v1.WorkerSpec{Runtimes: []v1.RuntimeSpec{{Name: "cloud-hypervisor"}}}}}}
	if err := c.Create(ctx, h); err != nil {
		t.Fatal(err)
	}
	want := []v1.RuntimeSpec{{Name: "cloud-hypervisor"}, {Name: "docker"}}
	if err := updateWorkerRuntimes(ctx, c, "intel", want); err != nil {
		t.Fatal(err)
	}
	var got v1.Host
	if err := c.Get(ctx, "Host", "", "intel", &got); err != nil {
		t.Fatal(err)
	}
	if rs := got.Spec.Components.Worker.Runtimes; len(rs) != 2 || rs[1].Name != "docker" || got.Labels["site"] != "intel" || got.Spec.InternalIP != "203.0.113.30" {
		t.Fatalf("after the rerun: %+v labels %v", got.Spec, got.Labels)
	}
}

// The fact is a size with its unit: GNU du -BG printed "64" on the Intel, and --loop-size 64 is 64
// bytes to truncate.
func TestTheStorageFileFactHasItsUnit(t *testing.T) {
	if !strings.Contains(checkScript, `loop_file=$(( ($(stat -c %s /var/lib/kevaso-storage.img) + 1073741823) / 1073741824 ))G"`) {
		t.Fatal("the check's loop_file line changed: keep the G")
	}
}
