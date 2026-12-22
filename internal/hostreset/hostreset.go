// Package hostreset takes what Kevaso installed on a host off it again, so the machine can be
// reused without reinstalling its OS (kvoadm reset; the metal test machine's reset). It is pure:
// shell scripts to run as root and functions that read their output. Running them is the
// caller's (over SSH).
//
//   - The install record: what the host looked like before Kevaso was installed (its packages,
//     nftables tables, IP forwarding, whether the kevaso volume group already existed, Docker's
//     daemon.json), written once by kvoadm before it installs anything (RecordScript).
//   - Inspect: the host now (InspectScript, ParseInspection): the record, whether Kevaso is
//     installed, the silos on it, the volume group and what it sits on.
//   - Decide: from the inspection and the operator's flags, the plan's input, what to tell the
//     operator, or why not to go ahead (a host with silos, unless forced).
//   - Plan: the steps, in order. Checklist: what must be gone afterwards, each check printing
//     what's left. Leftovers: the difference between the record and the host after the plan.
//
// Without a record (an install older than the record), the plan falls back to fixed lists:
// Kevaso's own units, files, links, users and kevaso* tables, its containers by label, and the
// volume group on Kevaso's own loop file; no package is purged and IP forwarding is left as it is.
package hostreset

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"kevaso.com/core/builtin/kni"
	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/builtin/kri/container"
	"kevaso.com/core/builtin/kri/hostpkg"
	"kevaso.com/core/builtin/kri/openshell"
	"kevaso.com/core/sdk/kri"
)

// Paths on the host.
const (
	// RecordDir holds the install record. It is under /var/lib/kevaso-*; the reset removes it
	// last of all (RecordStep).
	// with the rest, after reading it.
	RecordDir  = "/var/lib/kevaso-install"
	RecordFile = RecordDir + "/record"
	// KevasoInstalledFile lists the packages Kevaso's runtimes installed (hostpkg.Recording).
	KevasoInstalledFile = hostpkg.InstalledFile
	// SavedDockerJSON is Docker's daemon.json as it was before Kevaso wrote its own.
	SavedDockerJSON = RecordDir + "/docker-daemon.json"
	// StorageImage is the loop file --loop-storage backs the volume group with.
	StorageImage = "/var/lib/kevaso-storage.img"
	// HostsMarker ends every /etc/hosts line Kevaso's tests add; the reset removes those lines.
	HostsMarker = "# kvt-e2e"
	// TestUnitPrefix starts the transient units Kevaso's tests start (systemd-run --unit=kvt-…).
	TestUnitPrefix = "kvt-"
	// DockerDaemonJSONPath is where Kevaso writes Docker's configuration.
	DockerDaemonJSONPath = "/etc/docker/daemon.json"
)

// LinkPatterns are Kevaso's (and its tests') network links, as sh case patterns: the bridges, the
// tests' links, the mesh, and the sandbox endpoint's link by its exact name.
const LinkPatterns = "kvbr*|kvt*|kevaso*|" + kni.SandboxIface

// VG is the volume group Kevaso's microVM runtime uses.
const VG = cloudhypervisor.VG

// Paths are Kevaso's own files, removed by every reset. Each is under one of AllowedRoots.
var Paths = []string{
	"/usr/local/bin/kevasod", "/usr/local/lib/kevaso",
	"/etc/kevaso", "/etc/kevaso-silos.nft", "/etc/profile.d/kevaso-secrets.sh",
	"/etc/systemd/system/kevasod.service", "/etc/systemd/system/kevaso-*.service", "/etc/systemd/system/kevaso-*.socket", "/etc/systemd/system/kevaso-*.d",
	"/opt/kevaso",
	"/var/lib/kevaso", "/var/lib/kevaso-*", "/var/cache/kevaso",
	"/run/kevaso", "/run/kevaso-*",
}

// DockerPaths are Docker's own directories, removed only when Kevaso installed Docker.
var DockerPaths = []string{"/var/lib/docker", "/var/lib/containerd", "/etc/docker"}

// PodmanPaths are podman's storage, removed only when Kevaso installed podman (its configuration
// in /etc/containers goes with the package).
var PodmanPaths = []string{"/var/lib/containers"}

// AllowedRoots are the only places the plan removes files under.
var AllowedRoots = []string{"/usr/local/bin/kevaso", "/usr/local/lib/kevaso", "/etc/kevaso", "/etc/docker", "/etc/profile.d/kevaso-", "/etc/systemd/system/kevaso",
	"/opt/kevaso", "/var/lib/kevaso", "/var/cache/kevaso", "/run/kevaso", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers"}

// mountPattern matches mount points under Kevaso's paths (an extended regular expression).
const mountPattern = `^/(var/lib/kevaso|run/kevaso|var/lib/docker|var/lib/containerd|var/lib/containers|opt/kevaso)`

// Processes that must not outlive a reset (pgrep -x names; the kernel keeps 15 characters).
var Processes = []string{"kevasod", "cloud-hypervisor", "ch-remote", "virtiofsd", "openshell-gateway"}

// DockerProcesses must not outlive a reset that removed Docker.
var DockerProcesses = []string{"dockerd", "containerd", "containerd-shim-runc-v2"}

// PodmanProcesses must not outlive a reset that removed podman (conmon watches each container).
var PodmanProcesses = []string{"conmon"}

// dockerDeps are what docker.io pulls in on Ubuntu, purged with it when the record shows they
// weren't there before.
var dockerDeps = []string{"containerd", "runc", "bridge-utils", "pigz", "ubuntu-fan", "docker-buildx", "docker-compose-v2"}

// Watched are the packages Kevaso's runtimes install (and their dependencies): a reset purges
// those its record didn't have. Others that appeared meanwhile (a kernel unattended-upgrades
// installed) aren't Kevaso's and are left alone.
func Watched() []string {
	seen := map[string]bool{}
	var out []string
	add := func(ps ...string) {
		for _, p := range ps {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	add(cloudhypervisor.Packages...)
	add(cloudhypervisor.VirtiofsdPackage)
	for _, ps := range container.Packages {
		add(ps...)
	}
	add(dockerDeps...)
	add(openshell.Package)
	sort.Strings(out)
	return out
}

// Ledger6 lists the IPv6 addresses Kevaso put on the host's uplink ("DEV ADDR/LEN" lines;
// internal/worker's Ledger6): IPv6 addresses have no labels. Those on the bridge go with it.
const Ledger6 = "/run/kevaso/ipv6-addresses"

// State is what a reset compares with the record.
type State struct {
	Packages  []string // installed packages (dpkg "ii")
	Tables    []string // nftables tables, "FAMILY NAME"
	IPForward string   // net.ipv4.ip_forward
	// IPForward6 is net.ipv6.conf.all.forwarding ("" when not known: a record older than the
	// IPv6 effort, or a host without IPv6).
	IPForward6 string
}

// StateScript prints the host's State in sections (ParseState reads it).
const StateScript = `echo '== packages'
dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' 2>/dev/null | awk '$1 == "ii" {print $2}' | sort -u
echo '== tables'
nft list tables 2>/dev/null | awk '$1 == "table" {print $2, $3}' | sort -u
echo '== ipforward'
sysctl -n net.ipv4.ip_forward
echo '== ipforward6'
sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null; true
`

// sections splits "== NAME" sectioned output; text before the first section is an error.
func sections(out string) (map[string][]string, error) {
	got := map[string][]string{}
	section := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "== ") {
			section = strings.TrimPrefix(line, "== ")
			if _, ok := got[section]; !ok {
				got[section] = nil
			}
			continue
		}
		if section == "" {
			return nil, fmt.Errorf("a line outside any section: %q", line)
		}
		got[section] = append(got[section], line)
	}
	return got, nil
}

// ParseState reads StateScript's output.
func ParseState(out string) (State, error) {
	sec, err := sections(out)
	if err != nil {
		return State{}, fmt.Errorf("state: %w", err)
	}
	for name := range sec {
		if name != "packages" && name != "tables" && name != "ipforward" && name != "ipforward6" {
			return State{}, fmt.Errorf("state: unknown section %q", name)
		}
	}
	return stateFrom(sec)
}

func stateFrom(sec map[string][]string) (State, error) {
	for _, want := range []string{"packages", "tables", "ipforward"} {
		if _, ok := sec[want]; !ok {
			return State{}, fmt.Errorf("state: no %q section", want)
		}
	}
	s := State{Packages: sec["packages"]}
	for _, t := range sec["tables"] {
		s.Tables = append(s.Tables, strings.Join(strings.Fields(t), " "))
	}
	if len(s.Packages) == 0 {
		return State{}, errors.New("state: no packages (not a Debian or Ubuntu machine?)")
	}
	if f := sec["ipforward"]; len(f) == 1 {
		s.IPForward = f[0]
	}
	if s.IPForward != "0" && s.IPForward != "1" {
		return State{}, fmt.Errorf("state: ip_forward %q", s.IPForward)
	}
	if f := sec["ipforward6"]; len(f) == 1 && (f[0] == "0" || f[0] == "1") { // optional: older records have none
		s.IPForward6 = f[0]
	}
	return s, nil
}

// Render is State in StateScript's format.
func (s State) Render() string {
	var b strings.Builder
	b.WriteString("== packages\n")
	for _, p := range s.Packages {
		b.WriteString(p + "\n")
	}
	b.WriteString("== tables\n")
	for _, t := range s.Tables {
		b.WriteString(t + "\n")
	}
	b.WriteString("== ipforward\n" + s.IPForward + "\n")
	if s.IPForward6 != "" {
		b.WriteString("== ipforward6\n" + s.IPForward6 + "\n")
	}
	return b.String()
}

// Record is the install record: the host before Kevaso.
type Record struct {
	State
	VGBefore         bool // the kevaso volume group already existed: it isn't Kevaso's to remove
	DockerJSONBefore bool // Docker had a daemon.json, saved in SavedDockerJSON
}

// RecordScript writes the install record before anything of Kevaso's is installed. A second
// install keeps the first one's record ("kept"); a host where Kevaso is installed already with no
// record (an older install) gets none, since it would take in Kevaso's own changes ("older").
// Otherwise it prints "recorded".
const RecordScript = `set -e
if [ -s ` + RecordFile + ` ]; then echo kept; exit 0; fi
if [ -e /usr/local/bin/kevasod ] || [ -e /etc/systemd/system/kevasod.service ]; then echo older; exit 0; fi
umask 077
mkdir -p ` + RecordDir + `
{
` + StateScript + `echo '== storage'
if vgs ` + VG + ` >/dev/null 2>&1; then echo vg=present; else echo vg=absent; fi
echo '== docker'
if [ -f ` + DockerDaemonJSONPath + ` ]; then cp ` + DockerDaemonJSONPath + ` ` + SavedDockerJSON + `; echo daemon.json=saved; else echo daemon.json=absent; fi
} > ` + RecordFile + `.tmp
mv ` + RecordFile + `.tmp ` + RecordFile + `
echo recorded
`

// ParseRecord reads a record file.
func ParseRecord(out string) (Record, error) {
	sec, err := sections(out)
	if err != nil {
		return Record{}, fmt.Errorf("record: %w", err)
	}
	st, err := stateFrom(sec)
	if err != nil {
		return Record{}, fmt.Errorf("record: %w", err)
	}
	r := Record{State: st}
	switch {
	case slices.Contains(sec["storage"], "vg=present"):
		r.VGBefore = true
	case slices.Contains(sec["storage"], "vg=absent"):
	default:
		return Record{}, errors.New("record: no storage line")
	}
	switch {
	case slices.Contains(sec["docker"], "daemon.json=saved"):
		r.DockerJSONBefore = true
	case slices.Contains(sec["docker"], "daemon.json=absent"):
	default:
		return Record{}, errors.New("record: no docker line")
	}
	return r, nil
}

// Render is the record in its file's format.
func (r Record) Render() string {
	vg, dj := "absent", "absent"
	if r.VGBefore {
		vg = "present"
	}
	if r.DockerJSONBefore {
		dj = "saved"
	}
	return r.State.Render() + "== storage\nvg=" + vg + "\n== docker\ndaemon.json=" + dj + "\n"
}

// Purgeable are the watched packages installed now that base didn't have.
func Purgeable(base, now State) []string {
	watched := Watched()
	var out []string
	for _, p := range now.Packages {
		if slices.Contains(watched, p) && !slices.Contains(base.Packages, p) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// ExtraTables are the nftables tables now that base didn't have.
func ExtraTables(base, now State) []string {
	var out []string
	for _, t := range now.Tables {
		if !slices.Contains(base.Tables, t) {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

// KevasoTables are the tables named kevaso* (the fallback without a record).
func KevasoTables(now State) []string {
	var out []string
	for _, t := range now.Tables {
		if f := strings.Fields(t); len(f) == 2 && strings.HasPrefix(f[1], "kevaso") {
			out = append(out, t)
		}
	}
	return out
}

// Leftovers compares the host with base: watched packages added, tables added, packages base had
// that are gone (a purge took too much), IP forwarding changed.
func Leftovers(base, now State) []string { return LeftoversExcept(base, now, nil) }

// LeftoversExcept is Leftovers but for the packages the plan left on purpose (Decision.NotOurs:
// installed since the record, not by Kevaso).
func LeftoversExcept(base, now State, notOurs []string) []string {
	var out []string
	for _, p := range Purgeable(base, now) {
		if !slices.Contains(notOurs, p) {
			out = append(out, "package still installed: "+p)
		}
	}
	for _, t := range ExtraTables(base, now) {
		out = append(out, "nftables table still there: "+t)
	}
	for _, p := range base.Packages {
		if !slices.Contains(now.Packages, p) {
			out = append(out, "package of the record missing: "+p)
		}
	}
	if base.IPForward != now.IPForward {
		out = append(out, fmt.Sprintf("net.ipv4.ip_forward is %s, was %s", now.IPForward, base.IPForward))
	}
	if base.IPForward6 != "" && now.IPForward6 != "" && base.IPForward6 != now.IPForward6 {
		out = append(out, fmt.Sprintf("net.ipv6.conf.all.forwarding is %s, was %s", now.IPForward6, base.IPForward6))
	}
	return out
}

// Storage is what the plan does with the volume group.
type Storage int

const (
	// StorageKeep leaves the volume group and every volume on it alone.
	StorageKeep Storage = iota
	// StorageLoop removes it, only when it sits on StorageImage alone (refused otherwise, on the host).
	StorageLoop
	// StorageWipe removes it and its volumes wherever it sits, real disks included (--wipe-storage).
	StorageWipe
)

// DockerJSON is what a reset does with Docker's daemon.json when Docker stays.
type DockerJSON int

const (
	// DockerJSONIfKevasos removes it only when it is exactly what Kevaso writes on a host that had
	// none (no record: nothing says what was there).
	DockerJSONIfKevasos DockerJSON = iota
	// DockerJSONRestore puts back the one Docker had before (the record saved it).
	DockerJSONRestore
	// DockerJSONRemove removes it: the record says there was none before.
	DockerJSONRemove
)

// Step is one thing a reset does: a root shell script. A failed step doesn't stop the reset
// (everything is tried); the checklist decides whether the host is clean.
type Step struct {
	Name   string
	Script string
	// Destructive: it removes a silo's data (containers and their volumes, the volume group,
	// Kevaso's files). kvoadm reset runs one only once it has confirmed, right before it, that
	// kevasod and its fence don't run (StillRunningScript); the storage only once it has looked at
	// the host again, too.
	Destructive bool
	// Storage: it removes the volume group (and every volume on it).
	Storage bool
}

// PlanInput is what the plan needs to know.
type PlanInput struct {
	Purge []string // packages to purge
	// PurgeRecorded: the purge also takes, as the step finds them when it runs, the watched
	// packages Kevaso's install record (hostpkg.InstalledFile) names and that are installed: an
	// install the stop cut off is recorded by the step before (DpkgRepairScript) and was not
	// installed yet when Purge was read.
	PurgeRecorded bool
	Tables        []string // nftables tables to delete, "FAMILY NAME"
	IPForward     string   // the record's value; "" leaves it as it is
	IPForward6    string   // the record's IPv6 forwarding; "" leaves it as it is
	DockerOurs    bool     // Kevaso installed Docker: every container and image goes, then Docker itself
	PodmanOurs    bool     // Kevaso installed podman: every container, image and its storage go
	// DockerJSON is what happens to Docker's daemon.json when Docker stays.
	DockerJSON DockerJSON
	Storage    Storage
}

// DpkgRepairScript finishes what the stop cut off: an interrupted dpkg (dpkg --configure -a, when
// dpkg --audit names something, waiting up to five minutes for the lock), and an install whose
// record kevasod hadn't written (hostpkg.Recording's snapshot of what was there before, under an
// hour old: what is installed now and wasn't then is Kevaso's, appended to its record). Nothing on a
// host without dpkg.
var DpkgRepairScript = `command -v dpkg >/dev/null || exit 0
if [ -n "$(dpkg --audit 2>/dev/null)" ]; then
  echo "a package install was cut off: finishing it (dpkg --configure -a)"
  ok=0
  for i in $(seq 60); do
    DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold --configure -a && { ok=1; break; }
    sleep 5
  done
  [ $ok = 1 ] || exit 1
fi
f=` + hostpkg.InstalledFile + `
for b in "$f".before-*; do
  [ -f "$b" ] || continue
  if [ -n "$(find "$b" -mmin -60 2>/dev/null)" ]; then
    echo "an install's record wasn't written: recording what it installed"
    dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' 2>/dev/null | awk '$1 == "ii" {print $2}' | LC_ALL=C sort -u | LC_ALL=C comm -13 "$b" - >> "$f"
  fi
done
rm -f ` + hostpkg.InstalledFile + `.before-*
exit 0`

// ResetPackagesFile is the package list the reset notes before its first apt step: anything
// installed after it, during the reset, is the reset's own doing and goes again.
const ResetPackagesFile = "/run/kevaso-reset.packages"

// installedNow prints the installed packages, sorted for comm (hostpkg's, as a shell line).
const installedNow = `dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' 2>/dev/null | awk '$1 == "ii" {print $2}' | LC_ALL=C sort -u`

// notePackagesScript is the reset's first step before any apt: the package list now.
const notePackagesScript = installedNow + ` > ` + ResetPackagesFile + `
exit 0`

// purgeScript purges, in one apt transaction, what Kevaso installed: ok (the plan's) and, with a
// record, every package the install record names that is installed now, the dependencies apt
// brought along included. One transaction: purging the runtimes' packages first while a recorded
// package that depends on them (ubuntu-virt) is still there made apt install alternatives for it
// in the middle of the reset (libasound2t64, qemu-system-common, … on the OVH hosts), which no
// record names. Kept: a recorded package a package outside the record (the owner's) still needs,
// and what that needs in turn; never the owner's package itself (a dry run first: a purge that
// would take one is refused). Then anything installed since ResetPackagesFile, during the reset,
// is purged by name, and said. No autoremove, ever: it takes the host's own orphans too.
func purgeScript(ok []string, recorded bool, apt string) string {
	rec := hostpkg.InstalledFile
	s := `set -e
p=` + shQuote(strings.Join(ok, " ")) + `
inrec() { grep -qx "$1" ` + rec + ` 2>/dev/null; }
has() { case " $1 " in *" $2 "*) return 0 ;; esac; return 1; }
`
	if recorded {
		s += `R=""
for x in $(cat ` + rec + ` 2>/dev/null); do
  case "$x" in *[!A-Za-z0-9.+:_-]*) continue ;; esac
  dpkg-query -W -f '${db:Status-Abbrev}' "$x" 2>/dev/null | grep -q '^i' && R="$R $x"
done
keep=""
changed=1
while [ -n "$changed" ]; do
  changed=""
  for x in $R; do
    has "$keep" "$x" && continue
    for r in $(apt-cache rdepends --installed --no-recommends --no-suggests --no-enhances "$x" 2>/dev/null | awk 'NR > 2 {gsub(/[|]/, ""); print $1}'); do
      [ "$r" = "$x" ] && continue
      # rdepends --installed still lists alternatives that provide x and aren't installed
      # (dnsmasq-base-lua for dnsmasq-base): only an installed dependent needs x.
      dpkg-query -W -f '${db:Status-Abbrev}' "$r" 2>/dev/null | grep -q '^ii' || continue
      if ! inrec "$r" || has "$keep" "$r"; then keep="$keep $x"; changed=1; break; fi
    done
  done
done
for x in $R; do has "$keep" "$x" || has "$p" "$x" || p="$p $x"; done
q=""
for x in $p; do has "$keep" "$x" || q="$q $x"; done
p=$(echo $q)
[ -z "$keep" ] || echo "kept, a package outside Kevaso's install record needs them:$keep"
`
	}
	s += `if [ -n "$p" ]; then
  foreign=""
  for x in $(apt-get -s purge $p 2>/dev/null | awk '$1 == "Purg" || $1 == "Remv" {print $2}'); do
    has "$p" "$x" || inrec "$x" || foreign="$foreign $x"
  done
  if [ -n "$foreign" ]; then echo "not purged: it would take packages Kevaso didn't install:$foreign" >&2; exit 1; fi
  ` + apt + ` purge -y -qq $p
fi
if [ -s ` + ResetPackagesFile + ` ]; then
  n=$(` + installedNow + ` | LC_ALL=C comm -13 ` + ResetPackagesFile + ` - | tr '\n' ' ')
  n=$(echo $n)
  if [ -n "$n" ]; then
    echo "installed during the reset, purged: $n"
    ` + apt + ` purge -y -qq $n
  fi
fi
rm -f ` + ResetPackagesFile + `
`
	return s
}

// Plan is the reset, in order. Pure.
func Plan(in PlanInput) []Step {
	var steps []Step
	add := func(name, script string) { steps = append(steps, Step{Name: name, Script: script}) }
	destroys := func(name, script string) {
		steps = append(steps, Step{Name: name, Script: script, Destructive: true})
	}

	// 1. Nothing restarts anything: kevasod and the fence first, then every silo and gateway
	// unit, then the tests' transient units.
	add(StopStep, StopUnitsScript("kevasod.service", "kevaso-fence.service"))
	// Each unit by itself: disable (a transient unit has no file, and disable --now would then
	// stop nothing), stop (a failure is printed and fails the step), then SIGKILL to whatever
	// its stop left.
	add("stop every kevaso-* and "+TestUnitPrefix+"* unit", `rc=0
for u in $(systemctl list-units --all --plain --no-legend 'kevaso*' '`+TestUnitPrefix+`*' | awk '{print $1}'); do
  systemctl disable "$u" >/dev/null 2>&1
  systemctl stop "$u" || { echo "stopping $u failed"; rc=1; }
  systemctl kill -s KILL "$u" 2>/dev/null
done
for f in /etc/systemd/system/kevaso*.service /etc/systemd/system/kevaso*.socket; do [ -e "$f" ] && systemctl disable "$(basename "$f")" 2>/dev/null; done
exit $rc`)
	add("kill what is left", `for p in `+strings.Join(Processes, " ")+`; do pkill -KILL -x "$(printf %.15s "$p")"; done; sleep 1; true`)

	// 2. Containers: all of them when Docker is Kevaso's; otherwise only Kevaso's, by label.
	if in.DockerOurs {
		destroys("remove containers, volumes and images", `if command -v docker >/dev/null && systemctl is-active -q docker; then
  ids=$(docker ps -aq); [ -z "$ids" ] || docker rm -f $ids >/dev/null
  vs=$(docker volume ls -q); [ -z "$vs" ] || docker volume rm -f $vs >/dev/null
  docker system prune -af --volumes >/dev/null
fi
true`)
		add("stop docker", StopUnitsScript("docker.socket", "docker.service", "containerd.service"))
	} else {
		destroys("remove Kevaso's containers and volumes (by label)", `if command -v docker >/dev/null && systemctl is-active -q docker; then
  ids=$(docker ps -aq --filter label=kevaso.com/uid); [ -z "$ids" ] || docker rm -f $ids >/dev/null
  vs=$(docker volume ls -q --filter label=kevaso.com/volume); [ -z "$vs" ] || docker volume rm -f $vs >/dev/null
fi
true`)
	}

	// OpenShell's Docker driver: its sandboxes' containers carry no Kevaso label (with Docker
	// Kevaso's, they went above with everything else).
	if !in.DockerOurs {
		destroys("remove OpenShell's sandbox containers (by name)", `if command -v docker >/dev/null && systemctl is-active -q docker; then
  ids=$(docker ps -a --format '{{.ID}} {{.Names}}' | grep -E ' (.*[^a-z0-9])?kv-[0-9a-f]{10}([^0-9a-f].*)?$' | cut -d' ' -f1)
  [ -z "$ids" ] || docker rm -f $ids >/dev/null
fi
true`)
	}

	// Podman has no daemon: its containers are conmon processes, stopped here.
	if in.PodmanOurs {
		destroys("remove podman's containers, volumes and images", `if command -v podman >/dev/null; then
  podman rm -af -t 0 >/dev/null 2>&1; podman pod rm -af >/dev/null 2>&1; podman volume rm -af >/dev/null 2>&1
  podman system reset -f >/dev/null 2>&1
fi
true`)
	} else {
		destroys("remove Kevaso's podman containers and volumes (by label)", `if command -v podman >/dev/null; then
  ids=$(podman ps -aq --filter label=kevaso.com/uid); [ -z "$ids" ] || podman rm -f -t 0 $ids >/dev/null
  vs=$(podman volume ls -q --filter label=kevaso.com/volume); [ -z "$vs" ] || podman volume rm -f $vs >/dev/null
fi
true`)
	}

	// 3. The network.
	add("delete links ("+strings.ReplaceAll(LinkPatterns, "|", ", ")+")", `for l in $(ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1); do
  case "$l" in `+LinkPatterns+`) ip link del "$l";; esac
done
true`)
	if in.DockerOurs {
		add("delete docker0", `ip link show docker0 >/dev/null 2>&1 && ip link del docker0; true`)
		// dockerd's first start, before Kevaso's daemon.json turned its firewall off, made its
		// DOCKER* chains, and nothing removes them since. In a table that was there before the
		// install, the tables step leaves them, so they go here: the jumps to them first, then
		// the chains. Only when Docker was Kevaso's: a Docker that was there keeps its own.
		add("delete Docker's iptables chains", DockerChainsScript)
	}
	add("delete addresses labelled :kv", `ip -4 -o addr show | awk '$NF ~ /:kv$/ {print $2, $4, $NF}' | while read dev addr label; do ip addr del "$addr" dev "$dev" label "$label"; done; true`)
	add("delete the IPv6 addresses in "+Ledger6, `[ -f `+Ledger6+` ] && while read dev addr; do ip -6 addr del "$addr" dev "$dev" 2>/dev/null; done < `+Ledger6+`; true`)
	var del strings.Builder
	for _, t := range in.Tables {
		f := strings.Fields(t)
		if len(f) == 2 && safeWord(f[0]) && safeWord(f[1]) {
			fmt.Fprintf(&del, "nft delete table %s %s\n", f[0], f[1])
		}
	}
	add("delete nftables tables", del.String()+"true")
	if in.IPForward == "0" || in.IPForward == "1" {
		add("restore net.ipv4.ip_forward", "sysctl -qw net.ipv4.ip_forward="+in.IPForward)
	}
	if in.IPForward6 == "0" || in.IPForward6 == "1" {
		add("restore net.ipv6.conf.all.forwarding", "sysctl -qw net.ipv6.conf.all.forwarding="+in.IPForward6)
	}

	// 4. Storage.
	storage := func(name, script string) {
		steps = append(steps, Step{Name: name, Script: script, Destructive: true, Storage: true})
	}
	switch in.Storage {
	case StorageLoop:
		storage("remove volume group "+VG+" (on the loop file only)", `vg=`+VG+`
if vgs "$vg" >/dev/null 2>&1; then
  pvs=$(pvs --noheadings -o pv_name -S vg_name="$vg" | tr -d ' ')
  for p in $pvs; do
    case "$p" in
    /dev/loop*) b=$(losetup -n -O BACK-FILE "$p" | tr -d ' ')
      [ "$b" = `+StorageImage+` ] || { echo "refusing: volume group $vg is on $p ($b), not `+StorageImage+`" >&2; exit 1; } ;;
    *) echo "refusing: volume group $vg is on $p, a real disk (--wipe-storage removes it)" >&2; exit 1 ;;
    esac
  done
  lvremove -qq -fy "$vg"; vgremove -qq -fy "$vg"
  for p in $pvs; do pvremove -qq -fy "$p"; done
fi
for d in $(losetup -n -O NAME -j `+StorageImage+`); do losetup -d "$d"; done
rm -f `+StorageImage)
	case StorageWipe:
		storage("wipe volume group "+VG+" and every volume on it", `vg=`+VG+`
if vgs "$vg" >/dev/null 2>&1; then
  pvs=$(pvs --noheadings -o pv_name -S vg_name="$vg" | tr -d ' ')
  lvremove -qq -fy "$vg"; vgremove -qq -fy "$vg"
  for p in $pvs; do pvremove -qq -fy "$p"; done
fi
for d in $(losetup -n -O NAME -j `+StorageImage+`); do losetup -d "$d"; done
rm -f `+StorageImage)
	}

	// 5. Packages Kevaso installed, then what came with them. First, a package install that the
	// stop above cut off (kevasod installing a runtime's packages when the reset killed it) is
	// finished, or dpkg refuses every purge ("dpkg was interrupted") and the host stays half
	// installed. Only when dpkg says one was interrupted; it waits for the lock as apt does.
	add("note the packages installed now", notePackagesScript)
	add("finish an interrupted package install", DpkgRepairScript)
	var ok []string
	for _, p := range in.Purge {
		if safeWord(p) {
			ok = append(ok, p)
		}
	}
	// Wait for the dpkg lock as the install does: apt-daily or unattended-upgrades holding it for a
	// minute made the purge fail at once and left the packages behind.
	// No blanket autoremove, ever: it purges every orphan apt knows of, the host's own too (on an
	// OVH host's stock Ubuntu: pollinate, which was orphaned before Kevaso came). Only what Kevaso's
	// install record names goes (the owner's call).
	apt := "DEBIAN_FRONTEND=noninteractive apt-get -o " + hostpkg.LockTimeout
	switch {
	case in.PurgeRecorded:
		name := "purge " + strings.Join(ok, " ")
		if len(ok) == 0 {
			name = "purge what Kevaso's install record names"
		}
		add(name, purgeScript(ok, true, apt))
	case len(ok) > 0: // no record: what the plan names, and nothing apt would sweep along
		add("purge "+strings.Join(ok, " "), purgeScript(ok, false, apt))
	}

	// 6. Docker's configuration, files, the tests' /etc/hosts lines, users.
	// Docker stays when it isn't Kevaso's, and so do containers that aren't Kevaso's. Restarting
	// dockerd is what drops the daemon.json Kevaso wrote; without the live-restore that file set,
	// the restart stops containers that were running and Docker does not start them again. Those
	// that aren't Kevaso's are started again (foreignRestart). Podman has no such restart here;
	// the same script covers it if one is added.
	if !in.DockerOurs {
		restart := " && {\n" + foreignRestart("docker") + "\n}"
		switch in.DockerJSON {
		case DockerJSONRestore:
			add("restore Docker's daemon.json", `[ -f `+SavedDockerJSON+` ] && cp `+SavedDockerJSON+` `+DockerDaemonJSONPath+restart)
		case DockerJSONRemove:
			add("remove the daemon.json Kevaso made", `[ -f `+DockerDaemonJSONPath+` ] && rm -f `+DockerDaemonJSONPath+restart+`; true`)
		default:
			var cmp []string
			for _, shim := range []bool{false, true} {
				mine, _ := container.DockerDaemonConfig(nil, shim)
				cmp = append(cmp, `printf '%s' `+shQuote(string(mine))+` | cmp -s - `+DockerDaemonJSONPath)
			}
			add("remove Kevaso's daemon.json (only if it is still Kevaso's)", `[ -f `+DockerDaemonJSONPath+` ] && { `+strings.Join(cmp, " || ")+`; } && rm -f `+DockerDaemonJSONPath+restart+`; true`)
		}
	}
	add("unmount what is mounted under Kevaso's paths", `for m in $(awk '{print $2}' /proc/mounts | grep -E '`+mountPattern+`' | sort -r); do umount "$m" || umount -l "$m" || echo "can't unmount $m" >&2; done
left=$(awk '{print $2}' /proc/mounts | grep -E '`+mountPattern+`')
[ -z "$left" ] || { echo "still mounted, so nothing under Kevaso's paths is removed: $left" >&2; exit 1; }`)
	files := slices.Clone(Paths)
	if in.DockerOurs {
		files = append(files, DockerPaths...)
	}
	if in.PodmanOurs {
		files = append(files, PodmanPaths...)
	}
	// Never into another file system (a volume still mounted there), and not at all while
	// anything under these paths is mounted (K-022).
	// The install record (RecordDir, including hostpkg's installed list) is not among them: it
	// goes last (RecordStep), and only when every earlier step succeeded. rm's own status is the
	// step's: daemon-reload and reset-failed still run, and neither may hide a failed removal
	// (K-114: with the record gone, the next reset finds nothing to undo).
	// StorageKeep leaves the volume group. The loop file may still be one of its physical volumes
	// (the group was extended onto a real disk): /var/lib/kevaso-* would delete it.
	skipImage := ""
	if in.Storage == StorageKeep {
		skipImage = `[ "$f" = ` + StorageImage + ` ] && continue; `
	}
	destroys("remove Kevaso's files", `if awk '{print $2}' /proc/mounts | grep -qE '`+mountPattern+`'; then echo "something is still mounted under Kevaso's paths: not removing them" >&2; exit 1; fi
set --
for f in `+strings.Join(files, " ")+`; do `+skipImage+`[ "$f" = `+RecordDir+` ] || set -- "$@" "$f"; done
rm -rf --one-file-system "$@"
rc=$?
systemctl daemon-reload || true
systemctl reset-failed || true
exit $rc`)
	add("remove the tests' /etc/hosts lines", `sed -i '/`+HostsMarker+`$/d' /etc/hosts`)
	// OpenShell's gateway users (kvos-*) leave docker or kvm with userdel; their own groups go too.
	add("remove kevaso-* users, and OpenShell's "+openshell.UserPrefix+"* users", `for u in $(awk -F: '$1 ~ /^(kevaso-|`+openshell.UserPrefix+`)/ {print $1}' /etc/passwd); do userdel "$u"; done
for g in $(awk -F: '$1 ~ /^(kevaso-|`+openshell.UserPrefix+`)/ {print $1}' /etc/group); do groupdel "$g"; done
true`)
	add(RecordStep, `rm -rf --one-file-system `+RecordDir)
	return steps
}

// DockerChainsScript deletes dockerd's DOCKER* chains from every iptables table, IPv4 and IPv6,
// one table at a time in one iptables-restore --noflush (which reads the rules itself: nothing
// of them reaches a shell): each rule outside those chains that jumps to one or names docker0
// (its NAT for 172.17.0.0/16), its -A line turned into -D, which deletes by match; then each
// chain, flushed and deleted. Other chains and rules stay. A host without iptables, or without
// those chains and rules, is left as it is.
const DockerChainsScript = `for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null && command -v "$ipt-restore" >/dev/null || continue
  for t in filter nat mangle raw; do
    cmds=$("$ipt" -t "$t" -S 2>/dev/null | awk '
      $1 == "-N" && $2 ~ /^DOCKER/ { chains[++n] = $2; next }
      $1 == "-A" && $2 !~ /^DOCKER/ && (/ -j DOCKER/ || / docker0( |$)/) { sub(/^-A /, "-D "); print }
      END { for (i = 1; i <= n; i++) print "-F " chains[i]; for (i = 1; i <= n; i++) print "-X " chains[i] }')
    [ -n "$cmds" ] || continue
    printf '*%s\n%s\nCOMMIT\n' "$t" "$cmds" | "$ipt-restore" --noflush || echo "can't delete Docker's chains in $ipt -t $t" >&2
  done
done
true`

// DockerChainsCheckScript prints each DOCKER* chain left in an iptables table.
const DockerChainsCheckScript = `for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null || continue
  for t in filter nat mangle raw; do
    "$ipt" -t "$t" -S 2>/dev/null | awk -v w="$ipt -t $t" '$1 == "-N" && $2 ~ /^DOCKER/ {print w, $2}'
  done
done; true`

// RecordStep is the plan's last step: the install record goes. kvoadm reset runs it only when
// every step before it succeeded: a reset cut short keeps it, and run again it does the rest
// with what the record says (K-114: with the record gone, a second run found nothing to undo).
const RecordStep = "remove the install record"

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// kevasoContainerPrefix is the prefix of every container the container runtime names (Main, Pause,
// Init: container.NamesFor). OpenShell's sandboxes use it too (kv- and ten hex digits).
func kevasoContainerPrefix() string {
	n := container.NamesFor(kri.ID{Namespace: "x", Name: "y", UID: "z"})
	p := strings.TrimSuffix(n.Main, n.Short)
	if p == "" || p == n.Main || !strings.HasPrefix(n.Pause, p) || !strings.HasPrefix(n.Init, p) {
		return "kv-"
	}
	return p
}

// foreignRestart restarts eng (docker or podman) and starts again every container that was
// running, is not running afterwards, and is not Kevaso's. Kevaso's carry the label
// kevaso.com/uid or a name with kevasoContainerPrefix (builtin/kri/container). It prints one
// line per container it started, "started foreign container NAME again". A start that fails
// fails the script; the restart itself is best-effort (the daemon.json still has to go).
func foreignRestart(eng string) string {
	if !safeWord(eng) {
		return "echo 'refusing to restart an unsafe engine name' >&2; exit 1"
	}
	prefix := kevasoContainerPrefix()
	// A name containing kv- and ten hex digits is an OpenShell sandbox container even when it
	// doesn't start with the prefix (the removal step matches the same shape).
	openShell := `(^|[^a-z0-9])` + prefix + `[0-9a-f]{10}([^0-9a-f]|$)`
	return `rc=0
ids=
if command -v ` + eng + ` >/dev/null 2>&1 && systemctl is-active -q ` + eng + `; then
  for id in $(` + eng + ` ps -q 2>/dev/null); do
    case "$id" in *[!0-9a-fA-F]*) continue;; esac
    name=$(` + eng + ` inspect -f '{{.Name}}' "$id" 2>/dev/null) || continue
    name=${name#/}
    label=$(` + eng + ` inspect -f '{{if .Config.Labels}}{{index .Config.Labels "kevaso.com/uid"}}{{end}}' "$id" 2>/dev/null) || continue
    case "$label" in ""|"<no value>") ;; *) continue;; esac
    case "$name" in ` + prefix + `*) continue;; esac
    if printf '%s\n' "$name" | grep -qE '` + openShell + `'; then continue; fi
    ids="$ids $id"
  done
fi
systemctl try-restart ` + eng + ` || true
for id in $ids; do
  running=$(` + eng + ` inspect -f '{{.State.Running}}' "$id" 2>/dev/null || echo false)
  [ "$running" = true ] && continue
  name=$(` + eng + ` inspect -f '{{.Name}}' "$id" 2>/dev/null)
  name=${name#/}
  if ` + eng + ` start "$id" >/dev/null; then
    echo "started foreign container ${name:-$id} again"
  else
    echo "could not start foreign container ${name:-$id} again" >&2
    rc=1
  fi
done
exit $rc`
}

// safeWord is a name the plan may put in a command unquoted.
func safeWord(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.+:", r)
		if !ok {
			return false
		}
	}
	return true
}

// Check is one checklist item: a script that prints what is left (nothing: clean) and exits 0.
type Check struct {
	Name   string
	Script string
}

// CheckOptions say what the checklist expects gone.
type CheckOptions struct {
	Ports      []int // TCP ports nothing may listen on (except on loopback)
	DockerGone bool  // Docker was Kevaso's: it must be gone too
	PodmanGone bool  // podman was Kevaso's: it must be gone too
	KeepVG     bool  // the volume group was kept on purpose: don't report it
}

// KevasoPorts are the TCP ports kevasod listens on.
var KevasoPorts = []int{2379, 2380, 6443}

// Checklist is everything that must be gone after a reset. Pure.
func Checklist(o CheckOptions) []Check {
	var portList []string
	for _, p := range o.Ports {
		portList = append(portList, fmt.Sprint(p))
	}
	procs := slices.Clone(Processes)
	files := slices.Clone(Paths)
	links := "kvbr|kvt|kevaso|" + kni.SandboxIface + "$"
	if o.DockerGone {
		procs = append(procs, DockerProcesses...)
		files = append(files, DockerPaths...)
		links += "|docker0"
	}
	if o.PodmanGone {
		procs = append(procs, PodmanProcesses...)
		files = append(files, PodmanPaths...)
	}
	skipImage := ""
	if o.KeepVG {
		skipImage = `[ "$f" = ` + StorageImage + ` ] && continue; `
	}
	checks := []Check{
		{"no Kevaso unit is loaded", `systemctl list-units --all --plain --no-legend 'kevaso*' '` + TestUnitPrefix + `*' | awk '{print $1}'`},
		{"no Kevaso process runs", `for p in ` + strings.Join(procs, " ") + `; do pgrep -x "$(printf %.15s "$p")" >/dev/null && echo "$p"; done; true`},
		{"no Kevaso file is left", `for f in ` + strings.Join(files, " ") + `; do ` + skipImage + `[ -e "$f" ] && echo "$f"; done; true`},
		{"nothing is mounted under Kevaso's paths", `awk '{print $2}' /proc/mounts | grep -E '` + mountPattern + `'; true`},
		{"no Kevaso link is left", `ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^(` + links + `)'; true`},
		{"no :kv address is left", `ip -4 -o addr show | awk '$NF ~ /:kv$/ {print $2, $4}'`},
		{"no IPv6 address of " + Ledger6 + " is left", `[ -f ` + Ledger6 + ` ] && while read dev addr; do ip -6 -o addr show dev "$dev" 2>/dev/null | grep -qF " $addr " && echo "$dev $addr"; done < ` + Ledger6 + `; true`},
		{"no nftables table named kevaso*", `nft list tables 2>/dev/null | awk '$3 ~ /^kevaso/ {print $2, $3}'`},
		{"no Kevaso container", `command -v docker >/dev/null && systemctl is-active -q docker && docker ps -aq --filter label=kevaso.com/uid
command -v podman >/dev/null && podman ps -aq --filter label=kevaso.com/uid; true`},
		{"no kevaso-* or " + openshell.UserPrefix + "* user or group", `awk -F: '$1 ~ /^(kevaso-|` + openshell.UserPrefix + `)/ {print "user " $1}' /etc/passwd; awk -F: '$1 ~ /^(kevaso-|` + openshell.UserPrefix + `)/ {print "group " $1}' /etc/group`},
		{"no " + openshell.UserPrefix + "* member of docker or kvm", `awk -F: '($1 == "docker" || $1 == "kvm") && $4 ~ /(^|,)` + openshell.UserPrefix + `/ {print $1 ": " $4}' /etc/group`},
		{"no OpenShell sandbox container (kv-[0-9a-f]{10})", `command -v docker >/dev/null && systemctl is-active -q docker && docker ps -a --format '{{.ID}} {{.Names}}' | grep -E ' (.*[^a-z0-9])?kv-[0-9a-f]{10}([^0-9a-f].*)?$'; true`},
		{"no test line in /etc/hosts", `grep -F -e '` + HostsMarker + `' /etc/hosts; true`},
		{"nothing listens on Kevaso's ports", `ss -Htlnu | awk '{print $5}' | while read a; do p=${a##*:}; h=${a%:*}
  case "$h" in 127.*|\[::1\]) continue;; esac
  for w in ` + strings.Join(portList, " ") + `; do [ "$p" = "$w" ] && echo "$a"; done
done; true`},
	}
	if !o.KeepVG {
		checks = append(checks,
			Check{"no loop device on " + StorageImage, `losetup -n -O NAME -j ` + StorageImage + ` 2>/dev/null`},
			Check{"no volume group " + VG, `vgs --noheadings -o vg_name ` + VG + ` 2>/dev/null | tr -d ' '`},
			Check{"no device-mapper device of " + VG, `dmsetup ls 2>/dev/null | awk '$1 ~ /^` + VG + `-/ {print $1}'`})
	}
	if o.DockerGone {
		checks = append(checks, Check{"no docker", `command -v docker containerd dockerd 2>/dev/null; true`},
			Check{"no DOCKER* iptables chain", DockerChainsCheckScript})
	}
	if o.PodmanGone {
		checks = append(checks, Check{"no podman", `command -v podman conmon 2>/dev/null; true`})
	}
	return checks
}

// Report puts a checklist's outputs (by check name) and the record comparison's leftovers into
// one error naming every leftover, or nil when clean. Pure.
func Report(checks []Check, outputs map[string]string, leftovers []string) error {
	var bad []string
	for _, c := range checks {
		if out := strings.TrimSpace(outputs[c.Name]); out != "" {
			bad = append(bad, fmt.Sprintf("%s: %s", c.Name, strings.ReplaceAll(out, "\n", ", ")))
		}
	}
	bad = append(bad, leftovers...)
	if len(bad) == 0 {
		return nil
	}
	return fmt.Errorf("%w:\n  - %s", ErrNotClean, strings.Join(bad, "\n  - "))
}

// ErrNotClean: the reset left something behind.
var ErrNotClean = errors.New("the host is not clean after the reset")

// StopStep is the plan's first step: kevasod and the fence stopped, so nothing new is placed or
// made on the host while the rest runs.
const StopStep = "stop kevasod and the fence"

// StillRunningScript prints what still runs of kevasod and its fence (nothing: neither runs): each
// unit in any state but inactive or failed (activating, deactivating, reloading, active), each with
// a main process, and every kevasod process of the host (the fence watcher is one too), wherever
// it came from. A stop step that succeeded may still leave a process (a unit left deactivating).
// A kevasod in another mount namespace than the host's is a silo's (Kevaso run in a container
// silo), not this host's: it never held the reset back for good (K-114). One whose namespace
// can't be told counts.
const StillRunningScript = `for u in kevasod.service kevaso-fence.service; do
  s=$(systemctl is-active "$u" 2>/dev/null)
  case "$s" in inactive|failed) ;; "") echo "unit $u: systemd doesn't say" ;; *) echo "unit $u is $s" ;; esac
  pid=$(systemctl show -p MainPID --value "$u" 2>/dev/null)
  case "$pid" in ""|0) ;; *) echo "unit $u has its main process $pid" ;; esac
done
host=$(readlink /proc/1/ns/mnt 2>/dev/null)
pgrep -a -x kevasod | while read -r p rest; do
  ns=$(readlink /proc/$p/ns/mnt 2>/dev/null)
  [ -n "$host" ] && [ -n "$ns" ] && [ "$ns" != "$host" ] && continue
  echo "process $p $rest"
done
true`

// StartAgainScript starts kevasod and its fence again: a reset that stopped them and then found
// the host changed since it was shown (a silo or volume placed meanwhile) undoes its first step.
// Each unit by itself, only those this host has (a control-plane-only node has no fence unit).
const StartAgainScript = `rc=0
for u in kevaso-fence.service kevasod.service; do
  [ "$(systemctl show -p LoadState --value "$u" 2>/dev/null)" = not-found ] && continue
  systemctl enable --now "$u" || { echo "starting $u failed"; rc=1; }
done
exit $rc`

// StopUnitsScript disables and stops each of units by itself, and only those this host has or
// that run: systemctl given several units refuses them all when one doesn't exist ("Unit file
// kevaso-fence.service does not exist" on a control-plane-only node) and stops nothing. Each
// failure is printed and fails the script; none is hidden.
func StopUnitsScript(units ...string) string {
	return `rc=0
for u in ` + strings.Join(units, " ") + `; do
  load=$(systemctl show -p LoadState --value "$u" 2>/dev/null)
  state=$(systemctl is-active "$u" 2>/dev/null)
  if [ "$load" = not-found ] && [ "$state" = inactive ]; then continue; fi # not on this host
  if [ "$load" != not-found ]; then systemctl disable "$u" || { echo "disabling $u failed"; rc=1; }; fi
  systemctl stop "$u" || { echo "stopping $u failed"; rc=1; }
done
exit $rc`
}
