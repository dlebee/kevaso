package kvoadm

// What a machine can run as a worker, read from the machine before anything is installed on it
// (checkScript's facts): kvoadm worker install and host enable-worker propose runtimes and
// storage from it, and never propose a runtime the machine can't run.

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
)

// RuntimeChoice is one runtime as detection sees it on a machine.
type RuntimeChoice struct {
	Name     string
	Proposed bool   // what kvoadm installs when nobody says otherwise
	Why      string // why it's proposed or offered
	Out      string // why the machine can't run it ("" when it can)
}

// vmRuntimes keep silo disks in the host's volume group: they need storage.
var vmRuntimes = map[string]bool{"cloud-hypervisor": true, "openshell": true}

// DetectRuntimes says, for a machine's facts, which runtimes it can run and which kvoadm proposes:
// a Mac gets tart and nothing else; Linux with KVM gets cloud-hypervisor (openshell, docker and
// podman are there to choose); Linux without KVM gets docker and podman. A runtime the machine
// can't run is listed with why, never proposed. Pure.
func DetectRuntimes(facts map[string]string) []RuntimeChoice {
	if facts["os_id"] == "macos" {
		return []RuntimeChoice{{Name: "tart", Proposed: true, Why: "a Mac runs macOS and Linux VMs with Tart, and nothing else"}}
	}
	kvm := facts["kvm"] == "yes"
	noKVM := "no /dev/kvm: this machine can't run microVMs (a VM needs nested virtualization turned on)"
	var out []RuntimeChoice
	if kvm {
		out = append(out,
			RuntimeChoice{Name: "cloud-hypervisor", Proposed: true, Why: "/dev/kvm is there: microVM silos"},
			RuntimeChoice{Name: "openshell", Why: "/dev/kvm is there: OpenShell sandboxes in microVMs"})
	} else {
		out = append(out, RuntimeChoice{Name: "cloud-hypervisor", Out: noKVM}, RuntimeChoice{Name: "openshell", Out: noKVM})
	}
	containers := "container silos"
	if !kvm {
		containers = "no /dev/kvm: container silos"
	}
	out = append(out,
		RuntimeChoice{Name: "docker", Proposed: !kvm, Why: containers},
		RuntimeChoice{Name: "podman", Proposed: !kvm, Why: containers})
	osc := RuntimeChoice{Name: "openshell-container", Why: "OpenShell sandboxes in containers"}
	if major, minor, ok := kernelVersion(facts["kernel"]); ok && (major < 6 || (major == 6 && minor < 2)) {
		osc.Out = fmt.Sprintf("Linux %d.%d: OpenShell's sandbox needs Linux 6.2 or later (Landlock)", major, minor)
	} else if v := facts["docker_version"]; v != "" {
		if major, err := strconv.Atoi(strings.SplitN(v, ".", 2)[0]); err == nil && major < 28 {
			osc.Out = fmt.Sprintf("Docker %s is installed: it needs Docker 28 or later (upgrade Docker, then kvoadm host enable-worker … --runtime openshell-container)", v)
		}
	}
	return append(out, osc)
}

// kernelVersion reads the major and minor of `uname -r` ("6.8.0-45-generic").
func kernelVersion(s string) (major, minor int, ok bool) {
	parts := strings.SplitN(s, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, err1 := strconv.Atoi(parts[0])
	end := 0
	for end < len(parts[1]) && parts[1][end] >= '0' && parts[1][end] <= '9' {
		end++
	}
	minor, err2 := strconv.Atoi(parts[1][:end])
	return major, minor, err1 == nil && err2 == nil
}

// Proposed are the runtimes detection proposes, in order.
func Proposed(choices []RuntimeChoice) []string {
	var out []string
	for _, c := range choices {
		if c.Proposed && c.Out == "" {
			out = append(out, c.Name)
		}
	}
	return out
}

// leftOut is why the machine can't run a runtime ("" when it can, or when detection doesn't
// know the runtime).
func leftOut(choices []RuntimeChoice, name string) string {
	for _, c := range choices {
		if c.Name == name {
			return c.Out
		}
	}
	return ""
}

// EmptyDisk is a whole disk with nothing on it: no partition, no filesystem, not mounted.
type EmptyDisk struct{ Device, Size string }

// StorageChoice is where a worker's silo disks go.
type StorageChoice struct {
	Needed      bool        // a microVM runtime is among the chosen ones
	VolumeGroup bool        // the machine has a 'kevaso' volume group already: nothing to set up
	// LoopFile is the size of Kevaso's storage file (LoopPath) when the machine has one: the volume
	// group it holds is attached again at each start only while the unit names it (--loop-storage).
	LoopFile string
	Disks       []EmptyDisk // empty disks found
	Device      string      // proposed in a terminal: the first empty disk
	LoopSize    string      // a file of this size at the default path: what's used with no terminal, or no disk
}

// LoopPath is where a worker's storage file goes when it has no disk of its own.
const LoopPath = "/var/lib/kevaso-storage.img"

// DetectStorage proposes where silo disks go, for the runtimes chosen: nothing when no microVM
// runtime is among them or the machine has its volume group; else an empty disk if there is one;
// else a file at the default path, sized to the room there is. Pure.
func DetectStorage(facts map[string]string, runtimes []string) StorageChoice {
	var s StorageChoice
	for _, r := range runtimes {
		s.Needed = s.Needed || vmRuntimes[r]
	}
	s.VolumeGroup = facts["vg"] == "yes"
	s.LoopFile = facts["loop_file"]
	for _, d := range strings.Split(facts["empty_disks"], ",") {
		if dev, size, ok := strings.Cut(strings.TrimSpace(d), ":"); ok && strings.HasPrefix(dev, "/dev/") {
			s.Disks = append(s.Disks, EmptyDisk{Device: dev, Size: size})
		}
	}
	if !s.Needed || s.VolumeGroup {
		return s
	}
	if len(s.Disks) > 0 {
		s.Device = s.Disks[0].Device // proposed in the wizard; taken only on a yes or --storage-device
	}
	s.LoopSize = loopSizeFor(atoiOr(facts["disk_free_gib"], 0))
	return s
}

// loopSizeFor is the storage file's size for the free room under /var/lib: 64G when there is
// plenty, three quarters of what's free otherwise (the file is sparse), never under 10G.
func loopSizeFor(freeGiB int) string {
	switch {
	case freeGiB >= 86:
		return "64G"
	case freeGiB*3/4 < 10:
		return "10G"
	}
	return strconv.Itoa(freeGiB*3/4) + "G"
}

// printDetection shows what detection found: each runtime with why it's proposed, offered or
// left out, and the storage.
func printDetection(out io.Writer, choices []RuntimeChoice, s StorageChoice) {
	_, _ = fmt.Fprintln(out, "What this machine can run:")
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, c := range choices {
		switch {
		case c.Out != "":
			_, _ = fmt.Fprintf(tw, "  ✗ %s\tleft out\t%s\n", c.Name, c.Out)
		case c.Proposed:
			_, _ = fmt.Fprintf(tw, "  ✓ %s\tproposed\t%s\n", c.Name, c.Why)
		default:
			_, _ = fmt.Fprintf(tw, "  · %s\tcan run\t%s\n", c.Name, c.Why)
		}
	}
	_ = tw.Flush()
	switch {
	case s.VolumeGroup && s.LoopFile != "":
		_, _ = fmt.Fprintf(out, "Storage: the machine has a 'kevaso' volume group in its %s file (%s): silo disks go there\n", s.LoopFile, LoopPath)
	case s.VolumeGroup:
		_, _ = fmt.Fprintln(out, "Storage: the machine has a 'kevaso' volume group: silo disks go there")
	case !s.Needed:
		_, _ = fmt.Fprintln(out, "Storage: none to set up (only the microVM runtimes keep silo disks in the volume group)")
	case len(s.Disks) > 0:
		var ds []string
		for _, d := range s.Disks {
			ds = append(ds, d.Device+" ("+d.Size+")")
		}
		_, _ = fmt.Fprintf(out, "Storage: empty disk(s) found: %s\n", strings.Join(ds, ", "))
	default:
		_, _ = fmt.Fprintf(out, "Storage: no empty disk found: silo disks go in a file at the default path (%s)\n", LoopPath)
	}
	_, _ = fmt.Fprintln(out)
}
