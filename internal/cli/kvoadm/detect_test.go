package kvoadm

import (
	"bytes"
	"strings"
	"testing"
)

func choice(cs []RuntimeChoice, name string) RuntimeChoice {
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	return RuntimeChoice{}
}

// What detection proposes, by machine: a Mac gets tart alone; Linux with KVM gets
// cloud-hypervisor; Linux without KVM gets docker and podman; and a runtime the machine can't run
// is never proposed, with why.
func TestDetectRuntimes(t *testing.T) {
	mac := DetectRuntimes(map[string]string{"os_id": "macos", "arch": "arm64"})
	if len(mac) != 1 || mac[0].Name != "tart" || !mac[0].Proposed {
		t.Fatalf("a Mac: %+v", mac)
	}

	kvm := DetectRuntimes(map[string]string{"os_id": "ubuntu", "kvm": "yes", "kernel": "6.8.0-45-generic"})
	if got := strings.Join(Proposed(kvm), ","); got != "cloud-hypervisor" {
		t.Fatalf("Linux with KVM proposes %q", got)
	}
	for _, name := range []string{"openshell", "docker", "podman", "openshell-container"} {
		if c := choice(kvm, name); c.Name == "" || c.Out != "" || c.Proposed {
			t.Errorf("Linux with KVM: %s should be there to choose, not proposed: %+v", name, c)
		}
	}

	bare := DetectRuntimes(map[string]string{"os_id": "ubuntu", "kvm": "no", "kernel": "6.8.0-45-generic"})
	if got := strings.Join(Proposed(bare), ","); got != "docker,podman" {
		t.Fatalf("Linux without KVM proposes %q", got)
	}
	for _, name := range []string{"cloud-hypervisor", "openshell"} {
		if c := choice(bare, name); !strings.Contains(c.Out, "no /dev/kvm") || c.Proposed {
			t.Errorf("without KVM %s is left out, with why: %+v", name, c)
		}
	}
	if leftOut(bare, "cloud-hypervisor") == "" || leftOut(bare, "docker") != "" || leftOut(bare, "unknown") != "" {
		t.Fatal("leftOut")
	}

	// openshell-container: left out below Linux 6.2, and where an older Docker is installed.
	old := DetectRuntimes(map[string]string{"os_id": "debian", "kvm": "yes", "kernel": "6.1.0-28-amd64"})
	if c := choice(old, "openshell-container"); !strings.Contains(c.Out, "Linux 6.1: OpenShell's sandbox needs Linux 6.2 or later") {
		t.Fatalf("Linux 6.1: %+v", c)
	}
	docker24 := DetectRuntimes(map[string]string{"os_id": "ubuntu", "kvm": "no", "kernel": "6.8.0", "docker_version": "24.0.7"})
	if c := choice(docker24, "openshell-container"); !strings.Contains(c.Out, "Docker 24.0.7 is installed: it needs Docker 28 or later") {
		t.Fatalf("Docker 24: %+v", c)
	}
	if c := choice(docker24, "docker"); !c.Proposed || c.Out != "" {
		t.Fatalf("docker itself still runs on Docker 24: %+v", c)
	}
	for _, facts := range []map[string]string{
		{"os_id": "ubuntu", "kvm": "no", "kernel": "6.8.0", "docker_version": "28.1.1"},
		{"os_id": "ubuntu", "kvm": "no", "kernel": "6.2.0"},
		{"os_id": "ubuntu", "kvm": "no", "kernel": "7.0.0-rc1", "docker_version": ""},
	} {
		if c := choice(DetectRuntimes(facts), "openshell-container"); c.Out != "" {
			t.Errorf("%v: left out: %s", facts, c.Out)
		}
	}
	for in, want := range map[string][2]int{"6.8.0-45-generic": {6, 8}, "5.15.0": {5, 15}, "6.2": {6, 2}, "6.12-rc3": {6, 12}} {
		if major, minor, ok := kernelVersion(in); !ok || major != want[0] || minor != want[1] {
			t.Errorf("kernel %s: %d.%d %v", in, major, minor, ok)
		}
	}
	if _, _, ok := kernelVersion("weird"); ok {
		t.Fatal("a kernel version read from nothing")
	}
}

// Storage: nothing to set up without a microVM runtime or with the volume group there; else an
// empty disk if there is one; else a file at the default path, sized to the room there is.
func TestDetectStorage(t *testing.T) {
	facts := map[string]string{"vg": "no", "empty_disks": "/dev/vdb:20G,/dev/vdc:100G,", "disk_free_gib": "37"}
	s := DetectStorage(facts, []string{"cloud-hypervisor"})
	if !s.Needed || s.Device != "/dev/vdb" || s.LoopSize != "27G" || len(s.Disks) != 2 || s.Disks[1] != (EmptyDisk{"/dev/vdc", "100G"}) {
		t.Fatalf("an empty disk: %+v", s)
	}
	if s := DetectStorage(facts, []string{"docker", "podman"}); s.Needed || s.Device != "" || s.LoopSize != "" {
		t.Fatalf("containers only need no volume group: %+v", s)
	}
	if s := DetectStorage(map[string]string{"vg": "yes", "empty_disks": "/dev/vdb:20G,"}, []string{"openshell"}); !s.VolumeGroup || s.Device != "" || s.LoopSize != "" {
		t.Fatalf("the volume group is there: %+v", s)
	}
	if s := DetectStorage(map[string]string{"vg": "no", "empty_disks": "", "disk_free_gib": "37"}, []string{"cloud-hypervisor"}); s.Device != "" || s.LoopSize != "27G" {
		t.Fatalf("no empty disk, 37 GiB free: %+v", s)
	}
	for free, want := range map[int]string{500: "64G", 86: "64G", 40: "30G", 12: "10G", 0: "10G"} {
		if got := loopSizeFor(free); got != want {
			t.Errorf("%d GiB free: %s, want %s", free, got, want)
		}
	}
}

func TestParseWorkerInstall(t *testing.T) {
	o, err := parseWorkerInstall([]string{"--host", "w1=ubuntu@203.0.113.20:2222", "--kevasod", "/k", "--region", "ca", "--zone", "a", "--label", "disk=ssd", "--behind-nat"})
	if err != nil {
		t.Fatal(err)
	}
	if o.Name != "w1" || !o.nameGiven || o.User != "ubuntu" || o.Address != "203.0.113.20" || o.SSHPort != 2222 || o.Region != "ca" || o.Zone != "a" ||
		o.Labels["disk"] != "ssd" || !o.BehindNAT || o.runtimesGiven || o.Install != "worker" || o.InternalIP != "203.0.113.20" {
		t.Fatalf("%+v", o)
	}
	o, err = parseWorkerInstall([]string{"--host", "203.0.113.20", "--kevasod", "/k", "--runtime", "docker", "--runtime", "podman", "--storage-device", "/dev/vdb"})
	if err != nil || o.Name != "203-0-113-20" || o.nameGiven || !o.runtimesGiven || len(o.Runtimes) != 2 || o.StorageDevice != "/dev/vdb" {
		t.Fatalf("%+v %v", o, err)
	}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no host":       {[]string{"--kevasod", "/k"}, "which machine? give --host [NAME=][USER@]ADDRESS[:PORT]"},
		"two hosts":     {[]string{"--kevasod", "/k", "--host", "a=203.0.113.1", "--host", "b=203.0.113.2"}, "one --host at a time (got a=203.0.113.1, b=203.0.113.2)"},
		"a role":        {[]string{"--kevasod", "/k", "--host", "a=203.0.113.1,db-only"}, "db-only is a system node's role: a worker has none"},
		"the old flag":  {[]string{"--kevasod", "/k", "--host", "a=203.0.113.1", "--install", "worker"}, "--install isn't a worker install flag"},
		"no kevasod":    {[]string{"--host", "a=203.0.113.1"}, "--kevasod PATH is required"},
		"a bad label":   {[]string{"--kevasod", "/k", "--host", "a=203.0.113.1", "--label", "x"}, "want key=value"},
		"both storages": {[]string{"--kevasod", "/k", "--host", "a=203.0.113.1", "--loop-storage", "10G", "--storage-device", "/dev/vdb"}, "--loop-storage or --storage-device, not both"},
		"a positional":  {[]string{"--kevasod", "/k", "--host", "a=203.0.113.1", "b"}, "one target only"},
	} {
		if _, err := parseWorkerInstall(c.args); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v\nwant %q", name, err, c.want)
		}
	}
}

// With no terminal nothing is asked: the runtimes and the storage are what detection proposes,
// flags given stay as given, and the full command that does the same is what WorkerCommand prints.
func TestPlanWorkerWithoutATerminal(t *testing.T) {
	kvm := map[string]string{"os_id": "ubuntu", "kvm": "yes", "kernel": "6.8.0", "vg": "no", "empty_disks": "/dev/vdb:20G,", "disk_free_gib": "37"}
	o, _ := parseWorkerInstall([]string{"--host", "w1=ubuntu@203.0.113.20:2222", "--kevasod", "/k", "--host-key", "SHA256:abc", "--label", "disk=ssd", "--region", "ca"})
	var out bytes.Buffer
	p, err := planWorker(&o, kvm, true, strings.NewReader(""), &out)
	if err != nil || p.Asked {
		t.Fatalf("%v asked=%v", err, p.Asked)
	}
	// An empty disk is there, and nobody said to take it: silo disks go in the file, and the
	// disk is named with the flag that takes it.
	if strings.Join(o.Runtimes, ",") != "cloud-hypervisor" || strings.Join(o.InitOptions.Runtimes, ",") != "cloud-hypervisor" || o.StorageDevice != "" || o.LoopStorage != "27G" {
		t.Fatalf("with KVM and an empty disk: runtimes %v, device %q, loop %q", o.Runtimes, o.StorageDevice, o.LoopStorage)
	}
	for _, want := range []string{"What this machine can run:", "✓ cloud-hypervisor", "proposed", "· docker", "can run", "Storage: empty disk(s) found: /dev/vdb (20G)",
		"an empty disk was found (/dev/vdb) and is left alone: silo disks go in a 27G file at /var/lib/kevaso-storage.img. To use the disk instead: --storage-device /dev/vdb"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("detection printed:\n%s\nwant %q", out.String(), want)
		}
	}
	want := "kvoadm worker install --host w1=ubuntu@203.0.113.20:2222 --kevasod /k --host-key SHA256:abc --runtime cloud-hypervisor --loop-storage 27G --region ca --label disk=ssd"
	if got := WorkerCommand(o); got != want {
		t.Fatalf("the equivalent command:\n%s\nwant\n%s", got, want)
	}
	// The command it prints parses back to the same worker, and then nothing is detected into it.
	again, err := parseWorkerInstall(strings.Fields(want)[3:])
	if err != nil || !again.runtimesGiven || again.LoopStorage != "27G" || again.Name != "w1" {
		t.Fatalf("%+v %v", again, err)
	}

	// No KVM: docker and podman, and no storage to set up.
	o, _ = parseWorkerInstall([]string{"--host", "203.0.113.21", "--kevasod", "/k"})
	out.Reset()
	if _, err := planWorker(&o, map[string]string{"os_id": "ubuntu", "kvm": "no", "kernel": "5.15.0", "vg": "no", "disk_free_gib": "100"}, true, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if strings.Join(o.Runtimes, ",") != "docker,podman" || o.StorageDevice != "" || o.LoopStorage != "" {
		t.Fatalf("without KVM: %v %q %q", o.Runtimes, o.StorageDevice, o.LoopStorage)
	}
	for _, want := range []string{"✗ cloud-hypervisor", "left out", "no /dev/kvm", "✗ openshell-container", "Linux 5.15"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("detection printed:\n%s\nwant %q", out.String(), want)
		}
	}
	if got := WorkerCommand(o); got != "kvoadm worker install --host 203-0-113-21=203.0.113.21 --kevasod /k --runtime docker --runtime podman" {
		t.Fatal(got)
	}

	// KVM and no empty disk: a file at the default path.
	o, _ = parseWorkerInstall([]string{"--host", "203.0.113.22", "--kevasod", "/k"})
	if _, err := planWorker(&o, map[string]string{"os_id": "ubuntu", "kvm": "yes", "kernel": "6.8.0", "vg": "no", "disk_free_gib": "37"}, true, strings.NewReader(""), &out); err != nil || o.LoopStorage != "27G" {
		t.Fatalf("%v loop %q", err, o.LoopStorage)
	}

	// Flags given are kept: nothing is detected over them. --storage-device takes the disk.
	o, _ = parseWorkerInstall([]string{"--host", "203.0.113.23", "--kevasod", "/k", "--runtime", "cloud-hypervisor", "--runtime", "docker", "--storage-device", "/dev/vdb"})
	out.Reset()
	if _, err := planWorker(&o, kvm, true, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if strings.Join(o.Runtimes, ",") != "cloud-hypervisor,docker" || o.LoopStorage != "" || o.StorageDevice != "/dev/vdb" || strings.Contains(out.String(), "left alone") {
		t.Fatalf("flags given were changed: %v %q %q\n%s", o.Runtimes, o.LoopStorage, o.StorageDevice, out.String())
	}
	// A runtime the machine can't run is refused, with why and what it can run.
	o, _ = parseWorkerInstall([]string{"--host", "203.0.113.23", "--kevasod", "/k", "--runtime", "cloud-hypervisor", "--runtime", "docker"})
	_, err = planWorker(&o, map[string]string{"os_id": "ubuntu", "kvm": "no", "kernel": "6.8.0", "vg": "no"}, true, strings.NewReader(""), &out)
	if err == nil || !strings.Contains(err.Error(), "this machine can't run what was asked for, so nothing was changed") ||
		!strings.Contains(err.Error(), "--runtime cloud-hypervisor: no /dev/kvm") || !strings.Contains(err.Error(), "Leave --runtime out to get what it can run (docker, podman)") {
		t.Fatalf("cloud-hypervisor with no KVM: %v", err)
	}
	o, _ = parseWorkerInstall([]string{"--host", "203.0.113.23", "--kevasod", "/k", "--runtime", "openshell-container"})
	if _, err := planWorker(&o, map[string]string{"os_id": "debian", "kvm": "yes", "kernel": "6.1.0", "vg": "yes"}, true, strings.NewReader(""), &out); err == nil || !strings.Contains(err.Error(), "needs Linux 6.2 or later") {
		t.Fatalf("openshell-container on Linux 6.1: %v", err)
	}

	// A Mac: tart, and no storage question.
	o, _ = parseWorkerInstall([]string{"--host", "mini=me@203.0.113.30", "--kevasod", "/k"})
	if _, err := planWorker(&o, map[string]string{"os_id": "macos", "arch": "arm64"}, true, strings.NewReader(""), &out); err != nil || strings.Join(o.Runtimes, ",") != "tart" || o.LoopStorage != "" || o.StorageDevice != "" {
		t.Fatalf("a Mac: %v %v %q %q", err, o.Runtimes, o.LoopStorage, o.StorageDevice)
	}
	// --runtime none stays none.
	o, _ = parseWorkerInstall([]string{"--host", "203.0.113.24", "--kevasod", "/k", "--runtime", "none"})
	if _, err := planWorker(&o, kvm, true, strings.NewReader(""), &out); err != nil || len(o.Runtimes) != 0 || o.StorageDevice != "" {
		t.Fatalf("--runtime none: %v %v %q", err, o.Runtimes, o.StorageDevice)
	}
	if got := WorkerCommand(o); !strings.Contains(got, "--runtime none") {
		t.Fatal(got)
	}
}

func TestEnableWorkerCommandAndUnitStorage(t *testing.T) {
	if got := EnableWorkerCommand("sys", InitOptions{Runtimes: []string{"cloud-hypervisor", "docker"}, LoopStorage: "27G"}); got != "kvoadm host enable-worker sys --runtime cloud-hypervisor --runtime docker --loop-storage 27G" {
		t.Fatal(got)
	}
	with := Unit(InitOptions{Name: "cp", Cluster: "c", Worker: true, LoopStorage: "20G"})
	if !unitHasStorage(with) || unitHasStorage(Unit(InitOptions{Name: "cp", Cluster: "c"})) {
		t.Fatal("unitHasStorage")
	}
}
