package hostreset

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// inspectOut is what InspectScript prints: record (nested sections as "=== "), installed, silos,
// the volume group, the state now.
func inspectOut(record *Record, installed bool, silos, pvs, lvs []string, now State) string {
	var b strings.Builder
	b.WriteString("== record\n")
	if record != nil {
		b.WriteString(strings.ReplaceAll(record.Render(), "== ", "=== "))
	}
	b.WriteString("== installed\n")
	if installed {
		b.WriteString("kevasod=yes\nrunning=yes\n")
	} else {
		b.WriteString("kevasod=no\nrunning=no\n")
	}
	b.WriteString("== silos\n" + strings.Join(silos, "\n") + "\n== storagefile\n")
	for _, p := range pvs {
		if strings.HasSuffix(p, StorageImage) {
			b.WriteString(StorageImage + " 60G\n")
		}
	}
	b.WriteString("== pvs\n" + strings.Join(pvs, "\n") + "\n== lvs\n" + strings.Join(lvs, "\n") + "\n== engvols\n")
	b.WriteString("== state\n" + strings.ReplaceAll(now.Render(), "== ", "=== "))
	return b.String()
}

// kevasoInstalled is what Kevaso's runtimes recorded installing to get from fresh to afterInstall.
var kevasoInstalled = []string{"containerd", "docker.io", "qemu-utils", "virtiofsd"}

var afterInstall = State{
	Packages:  append(slices.Clone(fresh.Packages), "docker.io", "containerd", "qemu-utils", "virtiofsd"),
	Tables:    []string{"bridge kevaso", "inet kevaso", "inet provider"},
	IPForward: "1",
}

func TestParseInspection(t *testing.T) {
	rec := Record{State: fresh, DockerJSONBefore: true}
	in, err := ParseInspection(inspectOut(&rec, true, []string{"vm kevaso-silo-0123456789.service", "container web/api"},
		[]string{"/dev/loop3 " + StorageImage}, []string{"kv-0123456789 5.00g", "kv-0123456789-ab12cd34 1.00g"}, afterInstall))
	if err != nil {
		t.Fatal(err)
	}
	if in.Record == nil || !in.Record.DockerJSONBefore || !slices.Equal(in.Record.Packages, fresh.Packages) {
		t.Errorf("record %+v", in.Record)
	}
	if !in.Installed || !in.Running || len(in.Silos) != 2 || len(in.Volumes) != 2 || !in.OnLoopFile() {
		t.Errorf("inspection %+v", in)
	}
	if !slices.Equal(in.Now.Tables, afterInstall.Tables) {
		t.Errorf("state now %+v", in.Now)
	}
	none, err := ParseInspection(inspectOut(nil, false, nil, nil, nil, fresh))
	if err != nil || none.Record != nil || none.Installed || len(none.PVs) != 0 || none.OnLoopFile() {
		t.Fatalf("a bare host: %+v %v", none, err)
	}
	if _, err := ParseInspection("== installed\nkevasod=no\n"); err == nil {
		t.Error("an inspection without its sections was accepted")
	}
	if _, err := ParseInspection(inspectOut(nil, false, nil, []string{"/dev/sdb"}, nil, fresh)); err == nil {
		t.Error("a malformed physical volume line was accepted")
	}
}

func TestDecideRefusesAHostWithSilos(t *testing.T) {
	in := Inspection{Installed: true, Silos: []string{"vm kevaso-silo-0123456789.service", "container web/api"}, Now: afterInstall}
	_, err := Decide(in, Flags{})
	if !errors.Is(err, ErrSilos) || !strings.Contains(err.Error(), "container web/api") || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("got %v", err)
	}
	d, err := Decide(in, Flags{Force: true})
	if err != nil || !strings.Contains(strings.Join(d.Summary, "\n"), "destroy the silos still here (--force): vm kevaso-silo") {
		t.Fatalf("forced: %v %v", d.Summary, err)
	}
}

func TestDecideFromARecord(t *testing.T) {
	rec := Record{State: fresh}
	d, err := Decide(Inspection{Record: &rec, KevasoInstalled: kevasoInstalled, Installed: true, PVs: []PV{{"/dev/loop3", StorageImage}}, Volumes: []string{"kv-01-ab 1.00g"}, Now: afterInstall}, Flags{WipeStorage: true})
	if err != nil {
		t.Fatal(err)
	}
	p := d.Plan
	if !slices.Equal(p.Purge, []string{"containerd", "docker.io", "qemu-utils", "virtiofsd"}) || !slices.Equal(p.Tables, []string{"bridge kevaso", "inet kevaso"}) ||
		p.IPForward != "0" || !p.DockerOurs || p.Storage != StorageLoop || !d.Checks.DockerGone || d.Checks.KeepVG {
		t.Fatalf("plan %+v checks %+v", p, d.Checks)
	}
	if !slices.Equal(d.Lost, []string{"kv-01-ab 1.00g"}) {
		t.Errorf("lost %v", d.Lost)
	}
	sum := strings.Join(d.Summary, "\n")
	for _, want := range []string{"from the install record", "Docker was installed by Kevaso", "loop file", "kvoadm host remove"} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q:\n%s", want, sum)
		}
	}
	if strings.Contains(sum, "inet provider") {
		t.Error("a table of the record is to be deleted")
	}

	// Docker was there before: it stays, its daemon.json comes back.
	before := Record{State: State{Packages: append(slices.Clone(fresh.Packages), "docker.io", "containerd"), Tables: fresh.Tables, IPForward: "1"}, DockerJSONBefore: true}
	d, err = Decide(Inspection{Record: &before, Installed: true, Now: afterInstall}, Flags{})
	if err != nil || d.Plan.DockerOurs || d.Plan.DockerJSON != DockerJSONRestore || d.Checks.DockerGone || slices.Contains(d.Plan.Purge, "docker.io") || d.Plan.IPForward != "1" {
		t.Fatalf("docker before: %+v %v", d.Plan, err)
	}
}

func TestDecidePodmanOurs(t *testing.T) {
	rec := Record{State: fresh}
	now := afterInstall
	now.Packages = append(slices.Clone(now.Packages), "podman", "catatonit")
	d, err := Decide(Inspection{Record: &rec, KevasoInstalled: append(slices.Clone(kevasoInstalled), "podman", "catatonit"), Now: now}, Flags{})
	if err != nil || !d.Plan.PodmanOurs || !d.Checks.PodmanGone || !slices.Contains(d.Plan.Purge, "podman") || !slices.Contains(d.Plan.Purge, "catatonit") {
		t.Fatalf("podman installed by Kevaso: %+v %+v %v", d.Plan, d.Checks, err)
	}
	if d, _ := Decide(Inspection{Record: &Record{State: now}, Now: now}, Flags{}); d.Plan.PodmanOurs {
		t.Error("a podman that was there before is treated as Kevaso's")
	}
}

func TestDecideRemovesTheDaemonJSONKevasoMade(t *testing.T) {
	before := Record{State: State{Packages: append(slices.Clone(fresh.Packages), "docker.io"), Tables: fresh.Tables, IPForward: "0"}}
	d, err := Decide(Inspection{Record: &before, Now: afterInstall}, Flags{})
	if err != nil || d.Plan.DockerOurs || d.Plan.DockerJSON != DockerJSONRemove {
		t.Fatalf("docker before, no daemon.json before: %+v %v", d.Plan, err)
	}
	if d, _ := Decide(Inspection{Now: afterInstall}, Flags{}); d.Plan.DockerJSON != DockerJSONIfKevasos {
		t.Errorf("no record: %+v", d.Plan)
	}
}

func TestDecideWithoutARecordUsesTheFixedLists(t *testing.T) {
	d, err := Decide(Inspection{Installed: true, Now: afterInstall}, Flags{})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Plan.Purge) != 0 || d.Plan.IPForward != "" || d.Plan.DockerOurs || !slices.Equal(d.Plan.Tables, []string{"bridge kevaso", "inet kevaso"}) {
		t.Fatalf("plan %+v", d.Plan)
	}
	sum := strings.Join(d.Summary, "\n")
	if !strings.Contains(sum, "NO INSTALL RECORD") || !strings.Contains(sum, "left installed") || !strings.Contains(sum, "docker.io") {
		t.Errorf("summary:\n%s", sum)
	}
}

func TestDecideNeverWipesARealDiskUnasked(t *testing.T) {
	rec := Record{State: fresh}
	disk := Inspection{Record: &rec, PVs: []PV{{"/dev/nvme1n1", "disk"}}, Volumes: []string{"kv-01 20.00g", "kv-01-ab 100.00g"}, Now: afterInstall}
	d, err := Decide(disk, Flags{Force: true})
	if err != nil || d.Plan.Storage != StorageKeep || !d.Checks.KeepVG || len(d.Lost) != 0 {
		t.Fatalf("a disk volume group without --wipe-storage: %+v lost %v %v", d.Plan, d.Lost, err)
	}
	if sum := strings.Join(d.Summary, "\n"); !strings.Contains(sum, "KEEP the volume group") || !strings.Contains(sum, "/dev/nvme1n1") || !strings.Contains(sum, "kv-01-ab 100.00g") {
		t.Errorf("summary:\n%s", sum)
	}
	d, err = Decide(disk, Flags{WipeStorage: true})
	if err != nil || d.Plan.Storage != StorageWipe || d.Checks.KeepVG || !slices.Equal(d.Lost, disk.Volumes) {
		t.Fatalf("--wipe-storage: %+v lost %v %v", d.Plan, d.Lost, err)
	}
	if !strings.Contains(strings.Join(d.Summary, "\n"), "WIPE the volume group") {
		t.Errorf("summary: %v", d.Summary)
	}
	// A volume group that was there before Kevaso is kept even on the loop file's path.
	pre := Record{State: fresh, VGBefore: true}
	d, _ = Decide(Inspection{Record: &pre, PVs: []PV{{"/dev/loop0", StorageImage}}, Now: afterInstall}, Flags{})
	if d.Plan.Storage != StorageKeep || !strings.Contains(strings.Join(d.Summary, "\n"), "it was there before Kevaso") {
		t.Errorf("a volume group from before: %+v %v", d.Plan, d.Summary)
	}
	// A loop device on some other file isn't Kevaso's either.
	d, _ = Decide(Inspection{Record: &rec, PVs: []PV{{"/dev/loop0", "/srv/other.img"}}, Now: afterInstall}, Flags{})
	if d.Plan.Storage != StorageKeep {
		t.Errorf("a loop device on another file: %+v", d.Plan)
	}
}

func TestInspectScriptPrintsEverySection(t *testing.T) {
	for _, sec := range []string{"record", "installed", "silos", "storagefile", "pvs", "lvs", "engvols", "state"} {
		if !strings.Contains(InspectScript, "echo '== "+sec+"'") {
			t.Errorf("InspectScript prints no %q section", sec)
		}
	}
	for _, nested := range []string{"=== packages", "=== tables", "=== ipforward", "sed 's/^== /=== /'"} {
		if !strings.Contains(InspectScript, nested) {
			t.Errorf("InspectScript doesn't nest %q", nested)
		}
	}
	if strings.Contains(InspectScript, "echo '== packages'") {
		t.Error("the state's sections aren't nested")
	}
}

// A volume group extended onto a real disk is kept, and so is the loop file that is still one of
// its physical volumes. The files step's /var/lib/kevaso-* would otherwise delete that file.
func TestAVolumeGroupExtendedOntoADiskKeepsItsLoopFile(t *testing.T) {
	rec := Record{State: fresh}
	in := Inspection{Record: &rec, PVs: []PV{{"/dev/loop0", StorageImage}, {"/dev/nvme1n1", "disk"}}, Volumes: []string{"kv-01 10.00g"}, StorageFile: StorageImage + " 60G", Now: afterInstall}
	d, err := Decide(in, Flags{})
	if err != nil || d.Plan.Storage != StorageKeep || !d.Checks.KeepVG {
		t.Fatalf("extended onto a real disk: %+v checks %+v %v", d.Plan, d.Checks, err)
	}
	if !strings.Contains(strings.Join(d.Summary, "\n"), "KEEP the volume group") {
		t.Fatalf("summary: %v", d.Summary)
	}
	var files string
	for _, s := range Plan(d.Plan) {
		if strings.Contains(s.Script, "lvremove") || strings.Contains(s.Script, "vgremove") || strings.Contains(s.Script, "rm -f "+StorageImage) {
			t.Fatalf("step %q removes the kept volume group", s.Name)
		}
		if strings.Contains(s.Name, "remove Kevaso's files") {
			files = s.Script
		}
	}
	if !strings.Contains(files, `[ "$f" = `+StorageImage+` ] && continue`) {
		t.Fatal("the files step removes the loop file that still backs the kept volume group")
	}
	var loopLeft bool
	for _, c := range Checklist(d.Checks) {
		if strings.Contains(c.Name, "loop device") {
			loopLeft = true
		}
		if strings.Contains(c.Name, "no Kevaso file") && !strings.Contains(c.Script, `[ "$f" = `+StorageImage+` ] && continue`) {
			t.Fatal("the checklist reports the kept loop file as leftover")
		}
	}
	if loopLeft {
		t.Fatal("a kept volume group is reported because its loop device is still attached")
	}
}

// K-007: after a reboot the loop file isn't attached, no volume group is seen, and the reset
// deleted the file (every microVM disk and volume in it) without a word.
func TestAStorageFileIsNeverStray(t *testing.T) {
	rec := Record{State: fresh}
	in := Inspection{Record: &rec, StorageFile: StorageImage + " 60G", Now: afterInstall}
	d, err := Decide(in, Flags{WipeStorage: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Lost) == 0 || !strings.Contains(strings.Join(d.Lost, " "), StorageImage) {
		t.Fatalf("the storage file isn't listed as lost: %v", d.Lost)
	}
	if !strings.Contains(strings.Join(d.Summary, "\n"), "storage file "+StorageImage) {
		t.Errorf("the summary doesn't say it: %v", d.Summary)
	}
	// With its volume group seen, the file is still named among what is lost.
	in.PVs, in.Volumes = []PV{{"/dev/loop0", StorageImage}}, []string{"kv-01 5.00g"}
	d, _ = Decide(in, Flags{WipeStorage: true})
	if !slices.Contains(d.Lost, "kv-01 5.00g") || !strings.Contains(strings.Join(d.Lost, " "), StorageImage) {
		t.Errorf("lost: %v", d.Lost)
	}
}

func TestInspectFindsSilosOnDiskAndAttachesTheStorageFile(t *testing.T) {
	for _, want := range []string{"/etc/systemd/system/kevaso-silo-*.service", "/var/lib/kevaso-silos/*/", "losetup -r -f " + StorageImage, "pvscan --cache", "== storagefile"} {
		if !strings.Contains(InspectScript, want) {
			t.Errorf("InspectScript lacks %q", want)
		}
	}
	if strings.Index(InspectScript, "losetup -r -f") > strings.Index(InspectScript, "== pvs") {
		t.Error("the storage file is attached after the volume group is read")
	}
}

// K-113: Docker installed by a person after Kevaso (there now, not in the install record, and not
// in what Kevaso's runtimes recorded installing) is not Kevaso's: the package, its images and
// other containers stay; only Kevaso's containers and volumes go (by label), and the plan says
// what is left and why.
func TestDecideLeavesADockerSomeoneInstalledAfterKevaso(t *testing.T) {
	rec := Record{State: fresh}
	d, err := Decide(Inspection{Record: &rec, KevasoInstalled: []string{"qemu-utils", "virtiofsd"}, Installed: true, Now: afterInstall}, Flags{})
	if err != nil {
		t.Fatal(err)
	}
	if d.Plan.DockerOurs || d.Checks.DockerGone || slices.Contains(d.Plan.Purge, "docker.io") || slices.Contains(d.Plan.Purge, "containerd") {
		t.Fatalf("a Docker Kevaso didn't install is purged: %+v %+v", d.Plan, d.Checks)
	}
	if !slices.Equal(d.Plan.Purge, []string{"qemu-utils", "virtiofsd"}) || !slices.Equal(d.NotOurs, []string{"containerd", "docker.io"}) {
		t.Fatalf("purge %v, left %v", d.Plan.Purge, d.NotOurs)
	}
	sum := strings.Join(d.Summary, "\n")
	for _, want := range []string{"not installed by Kevaso either", "containerd docker.io", "Kevaso's containers and volumes go", "Docker stays (installed after Kevaso, and not by it)"} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q:\n%s", want, sum)
		}
	}
	if strings.Contains(sum, "it was there before") { // the record says it wasn't
		t.Errorf("summary says Docker was there before Kevaso:\n%s", sum)
	}
	plan := Plan(d.Plan)
	var all []string
	for _, st := range plan {
		all = append(all, st.Script)
	}
	script := strings.Join(all, "\n")
	for _, never := range []string{"docker system prune", "docker ps -aq;", "apt-get purge -y -qq docker.io", "/var/lib/docker"} {
		if strings.Contains(script, never) {
			t.Errorf("the plan has %q, for a Docker that isn't Kevaso's", never)
		}
	}
	if !strings.Contains(script, "--filter label=kevaso.com/uid") {
		t.Error("Kevaso's own containers aren't removed by label")
	}
	// No record of what Kevaso installed at all (nothing recorded): nothing is purged.
	d, err = Decide(Inspection{Record: &rec, Installed: true, Now: afterInstall}, Flags{})
	if err != nil || len(d.Plan.Purge) != 0 || d.Plan.DockerOurs {
		t.Fatalf("with nothing recorded as Kevaso's: %+v %v", d.Plan, err)
	}
	// Parsed from the inspection.
	out := strings.Replace(inspectOut(&rec, true, nil, nil, nil, afterInstall), "== installed\n", "== kevaso-installed\ndocker.io\nqemu-utils\n== installed\n", 1)
	in, err := ParseInspection(out)
	if err != nil || !slices.Equal(in.KevasoInstalled, []string{"docker.io", "qemu-utils"}) {
		t.Fatalf("parsed %v %v", in.KevasoInstalled, err)
	}
}

// Labelled docker and podman volumes with no silo on the host are the same kind of leftover as
// logical volumes on Kevaso's storage: they go only with --wipe-storage.
func TestDecideRefusesLabelledEngineVolumesWithNoSilo(t *testing.T) {
	rec := Record{State: fresh}
	for name, in := range map[string]Inspection{
		"a labelled volume":  {Record: &rec, EngineVolumes: []string{"kevaso-data"}, Now: afterInstall},
		"a list that failed": {Record: &rec, EngineVolumesUnknown: true, Now: afterInstall},
	} {
		if _, err := Decide(in, Flags{}); !errors.Is(err, ErrStrayVolumes) || !strings.Contains(err.Error(), "--wipe-storage") {
			t.Errorf("%s: %v, want ErrStrayVolumes naming --wipe-storage", name, err)
		}
		if d, err := Decide(in, Flags{WipeStorage: true}); err != nil {
			t.Errorf("%s with --wipe-storage: %v", name, err)
		} else if name == "a labelled volume" && !slices.Contains(d.Lost, "kevaso-data") {
			t.Errorf("%s with --wipe-storage doesn't name the volume as lost: %v", name, d.Lost)
		}
	}
	withSilo := Inspection{Record: &rec, Silos: []string{"container dev/web"}, EngineVolumes: []string{"kevaso-data"}, Now: afterInstall}
	if d, err := Decide(withSilo, Flags{Force: true}); err != nil {
		t.Fatalf("volumes with their silo, --force: %v", err)
	} else if d.Plan.DockerOurs {
		t.Fatalf("plan %+v", d.Plan)
	}
	out := inspectOut(&rec, true, nil, nil, nil, afterInstall)
	out = strings.Replace(out, "== engvols\n", "== engvols\nkevaso-data\nunreadable\n", 1)
	in, err := ParseInspection(out)
	if err != nil || !slices.Equal(in.EngineVolumes, []string{"kevaso-data"}) || !in.EngineVolumesUnknown {
		t.Fatalf("parsed volumes %v unknown %v %v", in.EngineVolumes, in.EngineVolumesUnknown, err)
	}
}

// K-114: volumes on Kevaso's own storage with no silo on the host (left under Retain, a deleted
// silo's disk, or a volume group that couldn't be read) go only with --wipe-storage.
func TestDecideRefusesStrayVolumesWithoutWipeStorage(t *testing.T) {
	rec := Record{State: fresh}
	for name, in := range map[string]Inspection{
		"volumes on the loop file": {Record: &rec, PVs: []PV{{"/dev/loop3", StorageImage}}, Volumes: []string{"kv-01-ab 1.00g"}, StorageFile: StorageImage + " 60G", Now: afterInstall},
		"a storage file not seen":  {Record: &rec, StorageFile: StorageImage + " 60G", Now: afterInstall},
	} {
		if _, err := Decide(in, Flags{}); !errors.Is(err, ErrStrayVolumes) || !strings.Contains(err.Error(), "--wipe-storage") {
			t.Errorf("%s: %v, want ErrStrayVolumes naming --wipe-storage", name, err)
		}
		if d, err := Decide(in, Flags{WipeStorage: true}); err != nil || d.Plan.Storage != StorageLoop {
			t.Errorf("%s with --wipe-storage: %+v %v", name, d.Plan, err)
		}
	}
	// An empty volume group on the loop file, and volumes with the silos they belong to (--force
	// says those go), are as before.
	empty := Inspection{Record: &rec, PVs: []PV{{"/dev/loop3", StorageImage}}, Now: afterInstall}
	if d, err := Decide(empty, Flags{}); err != nil || d.Plan.Storage != StorageLoop {
		t.Errorf("an empty volume group: %+v %v", d.Plan, err)
	}
	withSilo := Inspection{Record: &rec, Silos: []string{"vm kevaso-silo-01.service"}, PVs: []PV{{"/dev/loop3", StorageImage}}, Volumes: []string{"kv-01 20.00g"}, Now: afterInstall}
	if d, err := Decide(withSilo, Flags{Force: true}); err != nil || d.Plan.Storage != StorageLoop {
		t.Errorf("volumes with their silo, --force: %+v %v", d.Plan, err)
	}
}

// Seen on the Intel after a docker silo and a microVM were deleted under the default Retain: the
// refusal named only the docker volume and called it "a kept copy's" (kept copies are gone). It
// names both, on the engine and on the storage file, as what Retain leaves.
func TestStrayVolumesAreAllNamed(t *testing.T) {
	rec := Record{State: fresh}
	in := Inspection{Record: &rec, PVs: []PV{{"/dev/loop3", StorageImage}}, Volumes: []string{"kv-8d-1c 1.00g"},
		EngineVolumes: []string{"kv-09-data"}, StorageFile: StorageImage + " 20G", Now: afterInstall}
	_, err := Decide(in, Flags{})
	if !errors.Is(err, ErrStrayVolumes) {
		t.Fatalf("%v, want ErrStrayVolumes", err)
	}
	for _, want := range []string{"kv-09-data (docker or podman)", "kv-8d-1c 1.00g (on Kevaso's storage file", "reclaimPolicy Retain", "--wipe-storage"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal says no %q:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "kept copy") {
		t.Errorf("the refusal speaks of kept copies:\n%v", err)
	}
}
