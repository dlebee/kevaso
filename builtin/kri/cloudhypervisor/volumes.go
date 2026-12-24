package cloudhypervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"kevaso.com/core/sdk/kri"
)

// Volumes on a VM (ADR 0006, research E029). A silo's volumes reach its guest two ways:
//
//   - a local volume (no host folder) is a thin LV of its own, attached as an extra virtio disk with
//     a serial the guest finds it by (/dev/disk/by-id/virtio-SERIAL), formatted once by the guest;
//   - a volume that is a folder on the host (a mount class's, mounted by the plugin's node side; or
//     a device class's, mounted by kevasod) is shared over virtiofs: one virtiofsd per folder, in
//     a locked-down unit of its own, and a --fs device on the VMM; the guest mounts it by tag. No
//     credential of the storage ever enters the VM, only the folder.
//
// The guest mounts both at their mount paths (MountGuestVolumes, then at every boot from fstab).
// A volume change restarts the VM (no hot-add). Stopping undoes it in order: the VMM first, then
// the virtiofsd daemons (they hold the folder open), and only then may kevasod or the node side
// unmount the folders, which is what lets a move's handoff say "unmounted" truthfully.

// VirtiofsdBin is virtiofsd as the distribution's package installs it (Ubuntu's; E029 used 1.10).
const VirtiofsdBin = "/usr/libexec/virtiofsd"

// VirtiofsdFetched is the pinned upstream build, where the distribution has no package (Debian 12):
// see VirtiofsdPackage.
const VirtiofsdFetched = BinDir + "/virtiofsd"

// hasFetchedVirtiofsd says whether the install fetched upstream's build (it does only where
// there's no package, and removes it once there is one).
func (r *Runtime) hasFetchedVirtiofsd() bool {
	m, err := r.Host.Glob(VirtiofsdFetched)
	return err == nil && len(m) > 0
}

// VirtiofsdPath is the virtiofsd the units run: the fetched build where the install fetched one,
// the package's otherwise.
func (r *Runtime) VirtiofsdPath() string {
	if r.hasFetchedVirtiofsd() {
		return VirtiofsdFetched
	}
	return VirtiofsdBin
}

// virtiofsd runs as root, bounded (VirtiofsdCaps), and chroots itself into its share before it
// serves anything (--sandbox=chroot, which virtiofsd 1.10 refuses to do for any other user, real
// machines showed). A separate user would gain nothing: CAP_SETUID, which it needs to act as the
// guest's callers, makes any user root. Once in the share it keeps only VirtiofsdKeeps and empties
// its bounding set, so it can't chroot out again.

// VirtiofsdCaps bound what virtiofsd may ever hold, and why:
//   - CAP_CHOWN, CAP_FOWNER, CAP_DAC_OVERRIDE: the guest's root owns and changes files of any user
//     in its volume; virtiofsd acts for it on the host;
//   - CAP_SETUID, CAP_SETGID: it switches its file-system identity to the guest caller's, so
//     files are created with the guest's owners;
//   - CAP_SYS_CHROOT: --sandbox=chroot, so it can't see anything but the shared folder (it drops it
//     once in);
//   - CAP_SETPCAP: to drop its own capabilities and bounding set for the serving process (without
//     it virtiofsd fails: "can't apply the child capabilities").
//
// Left out on purpose: CAP_MKNOD (no device nodes from a guest on the host's disks), CAP_SETFCAP
// and CAP_FSETID (no file capabilities, no set-uid or set-gid files: a volume is data, never a way
// into the host); CAP_SYS_ADMIN and CAP_SYS_RESOURCE (no namespaces, no raised limits: the unit
// sets LimitNOFILE and virtiofsd leaves it alone). VirtiofsdDrops tells virtiofsd not to ask for them.
var VirtiofsdCaps = []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID", "CAP_SYS_CHROOT"}

// VirtiofsdDefaults are the capabilities virtiofsd 1.10 keeps for serving unless told otherwise
// (--modcaps); each must be in VirtiofsdCaps or in VirtiofsdDrops, or it exits at start.
var VirtiofsdDefaults = []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_SETGID", "CAP_SETUID", "CAP_MKNOD", "CAP_SETFCAP"}

// VirtiofsdDrops are virtiofsd's defaults it's told to leave out (--modcaps=-…).
var VirtiofsdDrops = []string{"CAP_FSETID", "CAP_MKNOD", "CAP_SETFCAP"}

// modcaps is VirtiofsdDrops as virtiofsd's --modcaps value (-fsetid:-mknod:…).
func modcaps() string {
	parts := make([]string, len(VirtiofsdDrops))
	for i, c := range VirtiofsdDrops {
		parts[i] = "-" + strings.ToLower(strings.TrimPrefix(c, "CAP_"))
	}
	return strings.Join(parts, ":")
}

// VolumeDisk is a local volume: a thin LV attached as an extra disk.
type VolumeDisk struct {
	Name, MountPath string
	SizeBytes       int64
	LV              string // in VG
	Serial          string // the guest sees /dev/disk/by-id/virtio-SERIAL (≤ 20 characters)
}

// Device is the LV's path on the host.
func (d VolumeDisk) Device() string { return "/dev/" + VG + "/" + d.LV }

// Share is a host folder shared over virtiofs.
type Share struct {
	Name, MountPath string
	HostPath        string // the folder on the host
	Tag             string // the guest mounts it by this (≤ 36 characters)
	Unit            string // its virtiofsd's systemd unit
	SocketUnit      string // the socket unit that holds its socket and starts Unit on a connection
	Socket          string // the vhost-user socket between virtiofsd and the VMM, in the silo's directory
}

// Layout is how a silo's disks and volumes are laid out on the host.
type Layout struct {
	Disks  []VolumeDisk
	Shares []Share
	// RootFile is the root disk as an image file on a mount class's folder (spec.disk.class), so it
	// moves with the silo; "" for the thin LV.
	RootFile string
}

// RootDisk is what the VMM boots from.
func (l Layout) RootDisk(n Names) string {
	if l.RootFile != "" {
		return l.RootFile
	}
	return "/dev/" + VG + "/" + n.LV
}

// volKey is a stable short name for one of a silo's volumes.
func volKey(n Names, name string) string {
	h := sha256.Sum256([]byte(n.Short + "/" + name))
	return hex.EncodeToString(h[:4])
}

// RootImage is the root disk's file name in its folder.
const RootImage = "root.raw"

// LayoutFor lays out a silo's volumes (sorted by name, so units are stable).
func LayoutFor(n Names, vols []kri.Volume, diskHostPath string) Layout {
	vs := append([]kri.Volume(nil), vols...)
	slices.SortFunc(vs, func(a, b kri.Volume) int { return strings.Compare(a.Name, b.Name) })
	var l Layout
	for _, v := range vs {
		k := volKey(n, v.Name)
		if v.HostPath == "" {
			l.Disks = append(l.Disks, VolumeDisk{Name: v.Name, MountPath: v.MountPath, SizeBytes: v.SizeBytes,
				LV: LocalVolumeLV(v.ID), Serial: "kv" + k})
			continue
		}
		l.Shares = append(l.Shares, Share{Name: v.Name, MountPath: v.MountPath, HostPath: v.HostPath, Tag: "kv" + k,
			Unit:       unitPrefix + n.Short + "-fs-" + k + ".service",
			SocketUnit: unitPrefix + n.Short + "-fs-" + k + ".socket",
			Socket:     n.Dir + "/vfs/" + k + ".sock"})
	}
	if diskHostPath != "" {
		l.RootFile = path.Join(diskHostPath, RootImage)
	}
	return l
}

// VMMArgs are the VMM's disk, share and memory arguments for a layout (E029: virtiofs needs the
// guest's memory shared with virtiofsd, memory shared=on), with a free-page-reporting balloon. A
// VM that may grow (maxMiB above memMiB: dynamic memory, E071) boots at memMiB with a virtio-mem
// region for the rest: plugged by ResizeMemory, costing the host nothing until the guest uses it.
func VMMArgs(n Names, l Layout, memMiB, maxMiB int64) []string {
	mem := "size=" + strconv.FormatInt(memMiB, 10) + "M"
	if maxMiB > memMiB {
		mem += ",hotplug_method=virtio-mem,hotplug_size=" + strconv.FormatInt(maxMiB-memMiB, 10) + "M"
	}
	if len(l.Shares) > 0 {
		mem += ",shared=on"
	}
	// The balloon never takes memory (size=0): it only lets the guest report the pages it freed
	// (free page reporting), which the host then takes back. Without it the VM holds every page
	// the guest ever touched, and its usage only grows (E057: a guest that freed 1.2 GiB still
	// cost the host all of it); with it the host's count follows the guest within a minute.
	args := []string{"--memory", mem, "--balloon", "size=0,deflate_on_oom=on,free_page_reporting=on",
		"--disk", "path=" + l.RootDisk(n) + ",image_type=raw", "path=" + n.Dir + "/seed.img,readonly=on,image_type=raw"}
	for _, d := range l.Disks {
		args = append(args, "path="+d.Device()+",image_type=raw,serial="+d.Serial)
	}
	for _, s := range l.Shares {
		args = append(args, "--fs", "tag="+s.Tag+",socket="+s.Socket)
	}
	return args
}

// VirtiofsdArgs are one share's virtiofsd arguments (E029: --cache=auto, --sandbox=chroot). Its
// socket comes from its socket unit (--fd=3, systemd's first passed descriptor); the unit sets the
// open-files limit, so virtiofsd doesn't try to raise it (--rlimit-nofile=0); it drops
// VirtiofsdDrops. --inode-file-handles=never is said, not left to the default: 1.10's default,
// but 1.13 made it "prefer", which needs CAP_DAC_READ_SEARCH (not in VirtiofsdCaps), and its
// child then fails at start ("can't apply the child capabilities").
func VirtiofsdArgs(s Share) []string {
	return []string{"--fd=3", "--shared-dir=" + s.HostPath, "--cache=auto", "--sandbox=chroot", "--rlimit-nofile=0", "--inode-file-handles=never", "--modcaps=" + modcaps()}
}

// VirtiofsdSocketUnit holds a share's socket for the VMM: made by systemd 0660 root:kevaso-vmm
// before anything connects, kept while virtiofsd comes and goes, and each connection (the first
// boot, each reboot inside the guest) starts a virtiofsd for it. virtiofsd making its own socket
// raced the VMM: it binds it 0700 and changes it after, and a VMM reconnecting in between (a reboot)
// got Permission denied and died.
func VirtiofsdSocketUnit(n Names, s Share) string {
	return `[Unit]
Description=Kevaso silo ` + n.Short + `: virtiofsd socket for volume ` + s.Name + `

[Socket]
ListenStream=` + s.Socket + `
SocketUser=root
SocketGroup=` + VMMUser + `
SocketMode=0660
DirectoryMode=0750
Accept=no
RemoveOnStop=yes
`
}

// VirtiofsdUnit is one share's virtiofsd, started by its socket unit (VirtiofsdSocketUnit): root
// bounded by VirtiofsdCaps (see there), no network, no devices, and of the host's files only the
// shared folder: the control plane's data, other silos and their shares, /run (the admin socket)
// and Kevaso's keys are out of sight. It serves one VMM connection and exits with it; the VMM's next
// connection (a reboot inside the guest) starts another.
//
// No ProcSubset=pid: virtiofsd reads /proc/sys/fs/nr_open at start, even with --rlimit-nofile=0.
// bin is the daemon (VirtiofsdPath).
func VirtiofsdUnit(n Names, s Share, bin string) string {
	caps := strings.Join(VirtiofsdCaps, " ")
	return `[Unit]
Description=Kevaso silo ` + n.Short + `: virtiofsd for volume ` + s.Name + `
Requires=` + s.SocketUnit + `
After=` + s.SocketUnit + `

[Service]
# Root's own group: virtiofsd keeps its own credentials for the guest's root (uid 0, gid 0), so
# files that root makes in the share get this group, and must get gid 0. The socket is the socket
# unit's.
User=root
Group=root
ExecStart=` + bin + ` ` + strings.Join(VirtiofsdArgs(s), " ") + `
Restart=no
LimitNOFILE=1048576
CapabilityBoundingSet=` + caps + `
# virtiofsd fails to apply its own capabilities ("failed to sync capabilities with the kernel")
# unless it starts with them ambient too.
AmbientCapabilities=` + caps + `
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
# Only the shared folder: the rest of /var/lib/kevaso (the control plane's
# data, other silos' volumes), other silos' directories and /run (kevasod's admin socket) are empty.
TemporaryFileSystem=/var/lib/kevaso:ro ` + SilosDir + `:ro /run:ro
BindPaths=` + s.HostPath + `
InaccessiblePaths=/root -/etc/kevaso -/etc/ssh -` + ImagesDir + `
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX
UMask=0007
`
}

// Step is one host command of a plan; Socket, if set, must exist before the next step.
type Step struct {
	Cmd    []string
	Socket string
}

// StartPlan starts a VM: each share's socket afresh (any virtiofsd left from the last boot
// stopped first), waiting for it, then the TAP and the VMM, whose connection starts virtiofsd.
func StartPlan(n Names, l Layout) []Step {
	var p []Step
	for _, s := range l.Shares {
		p = append(p, Step{Cmd: []string{"systemctl", "stop", s.Unit}},
			Step{Cmd: []string{"systemctl", "restart", s.SocketUnit}, Socket: s.Socket})
	}
	return append(p, Step{Cmd: []string{"ip", "link", "set", n.Tap, "up"}}, Step{Cmd: []string{"systemctl", "start", n.Unit}})
}

// StopPlan is what stopping does once the guest has powered off (or didn't): the VMM, then each
// share's socket (so nothing starts virtiofsd again) and virtiofsd. Only after it is a shared folder
// free to unmount.
func StopPlan(n Names, l Layout) [][]string {
	p := [][]string{{"systemctl", "stop", n.Unit}, {"systemctl", "reset-failed", n.Unit}}
	for _, s := range l.Shares {
		p = append(p, []string{"systemctl", "stop", s.SocketUnit}, []string{"systemctl", "stop", s.Unit},
			[]string{"systemctl", "reset-failed", s.Unit, s.SocketUnit})
	}
	return p
}

// fstabEscape escapes a path for fstab (spaces and the like as octal).
func fstabEscape(p string) string {
	var b strings.Builder
	for _, c := range []byte(p) {
		if c == ' ' || c == '\t' || c == '\n' || c == '\\' {
			fmt.Fprintf(&b, `\%03o`, c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// Fstab markers: the block the runtime owns in the guest's /etc/fstab.
const (
	fstabBegin = "# kevaso volumes: begin (written by the host, do not edit)"
	fstabEnd   = "# kevaso volumes: end"
)

// FstabBlock is the guest's fstab entries for a layout: mounted at every boot, and never holding
// a boot up if one is missing (nofail).
func FstabBlock(l Layout) string {
	lines := []string{fstabBegin}
	for _, d := range l.Disks {
		lines = append(lines, "/dev/disk/by-id/virtio-"+d.Serial+" "+fstabEscape(d.MountPath)+" ext4 noatime,nofail,x-systemd.device-timeout=30s 0 2")
	}
	for _, s := range l.Shares {
		lines = append(lines, s.Tag+" "+fstabEscape(s.MountPath)+" virtiofs nofail 0 0")
	}
	return strings.Join(append(lines, fstabEnd), "\n")
}

// GuestMountScript mounts a layout's volumes inside the guest (run as root through Exec): each new
// disk formatted once (only if it holds nothing at all), the fstab block replaced, then everything
// mounted, parents first. Idempotent.
//
// The fstab rewrite is crash-safe. The guest's root is ext4 with a delayed commit, and a truncate
// of /etc/fstab that never reaches disk leaves the file empty: the next boot stays read-only,
// and this script cannot repair it. The new file is written in the same directory, synced, and
// renamed over the old one. An empty or missing fstab is given a root line from the live mount
// first, and / is remounted read-write before any of that (a remount does not read fstab).
// KEVASO_GUEST_ETC overrides /etc so a test can point the script at a temporary root.
func GuestMountScript(l Layout) string {
	var b strings.Builder
	b.WriteString("set -e\n")
	for _, d := range l.Disks {
		dev := "/dev/disk/by-id/virtio-" + d.Serial
		fmt.Fprintf(&b, `d=%s
i=0; while [ ! -b "$d" ]; do i=$((i+1)); [ $i -le 30 ] || { echo "no disk $d for volume %s" >&2; exit 1; }; sleep 1; done
set +e; probe=$(blkid -p -o export -s TYPE -s PTTYPE "$d"); rc=$?; set -e
t=$(printf '%%s\n' "$probe" | sed -n 's/^TYPE=//p')
p=$(printf '%%s\n' "$probe" | sed -n 's/^PTTYPE=//p')
if [ "$rc" -eq 2 ] && [ -z "$p" ]; then mkfs.ext4 -q -m 0 "$d"; elif [ "$rc" -ne 0 ] || [ -z "$t" ]; then echo "$d holds something blkid can't name: not formatting it" >&2; exit 1; fi
`, shellQuote([]string{dev}), d.Name)
	}
	fmt.Fprintf(&b, `etcdir=${KEVASO_GUEST_ETC:-/etc}
fstab=$etcdir/fstab
# A root left read-only (an empty fstab) is remounted before any write. mount -o remount does not read fstab.
if findmnt -n -o OPTIONS / | tr ',' '\n' | grep -qx ro; then
  mount -o remount,rw /
fi
tmp=$(mktemp "$etcdir/fstab.XXXXXX")
if [ -s "$fstab" ]; then
  sed '/^%s$/,/^%s$/d' "$fstab" > "$tmp" || : > "$tmp"
else
  : > "$tmp"
fi
if ! grep -Eq '^[^#][^[:space:]]+[[:space:]]+/[[:space:]]' "$tmp"; then
  src=$(findmnt -n -o SOURCE /)
  typ=$(findmnt -n -o FSTYPE /)
  spec=$src
  label=$(blkid -s LABEL -o value "$src" 2>/dev/null || true)
  uuid=$(blkid -s UUID -o value "$src" 2>/dev/null || true)
  if [ -n "$label" ]; then spec="LABEL=$label"; elif [ -n "$uuid" ]; then spec="UUID=$uuid"; fi
  opts=defaults
  if [ "$typ" = ext4 ]; then opts=discard,commit=30,errors=remount-ro; fi
  { printf '%%s / %%s %%s 0 1\n' "$spec" "$typ" "$opts"; cat "$tmp"; } > "$tmp.n" && mv -f "$tmp.n" "$tmp"
fi
printf '%%s\n' %s >> "$tmp"
if [ -f "$fstab" ] && cmp -s "$tmp" "$fstab"; then
  rm -f "$tmp"
else
  # kevaso fstab: rename into place, never truncate /etc/fstab
  sync "$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$fstab"
  sync -f "$etcdir"
fi
systemctl daemon-reload
`, sedQuote(fstabBegin), sedQuote(fstabEnd), shellQuote([]string{FstabBlock(l)}))
	var paths []string
	for _, d := range l.Disks {
		paths = append(paths, d.MountPath)
	}
	for _, s := range l.Shares {
		paths = append(paths, s.MountPath)
	}
	slices.Sort(paths) // a parent sorts before what's inside it
	for _, p := range paths {
		q := shellQuote([]string{p})
		fmt.Fprintf(&b, "mkdir -p %s; mountpoint -q %s || mount %s\n", q, q, q)
	}
	// A local volume's disk may have grown (its claim did) since its filesystem was made: grown
	// online to the disk's size, mounted (nothing to do when it already is).
	for _, d := range l.Disks {
		dev := shellQuote([]string{"/dev/disk/by-id/virtio-" + d.Serial})
		fmt.Fprintf(&b, "resize2fs %s >/dev/null 2>&1 || echo \"growing the filesystem of volume %s failed\" >&2\n", dev, d.Name)
	}
	return b.String()
}

// sedQuote escapes a fixed line for a sed address inside the script's single quotes.
func sedQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `/`, `\/`, `.`, `\.`, `*`, `\*`, `[`, `\[`, `]`, `\]`, `^`, `\^`, `$`, `\$`, `'`, `'\''`)
	return r.Replace(s)
}

// LocalVolumePrefix starts every local Volume's LV: kvl-VOLUME. A silo's own LVs are kv-SHORT.
const LocalVolumePrefix = "kvl-"

// LocalVolumeLV is a local Volume's LV in VG: named after the Volume, not a silo, so it outlives
// every silo that uses it (kri.LocalVolumes).
func LocalVolumeLV(id string) string { return LocalVolumePrefix + id }

// validVolumeID: a Volume's name, as an LV's name takes it (lower-case letters, digits, -).
func validVolumeID(id string) bool {
	if id == "" || len(id) > 100 {
		return false
	}
	for _, c := range id {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// ListLocalVolumes implements kri.LocalVolumes: the local Volumes whose LV is in VG.
func (r *Runtime) ListLocalVolumes(ctx context.Context) ([]string, error) {
	out, err := r.Host.Run(ctx, "lvs", "--noheadings", "-o", "lv_name", VG)
	if err != nil { // a failed list is never "none held"
		return nil, fmt.Errorf("logical volumes in %s could not be listed: %w", VG, err)
	}
	var ids []string
	for _, f := range strings.Fields(string(out)) {
		if id, ok := strings.CutPrefix(f, LocalVolumePrefix); ok && validVolumeID(id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// DeleteLocalVolume implements kri.LocalVolumes: its LV goes, unless a silo of this runtime still
// has it among its volumes.
func (r *Runtime) DeleteLocalVolume(ctx context.Context, id string) error {
	if !validVolumeID(id) {
		return fmt.Errorf("local volume %q: not a Volume's name", id)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if bad := r.Unreadable(ctx); len(bad) > 0 { // a silo it can't read may use it
		return fmt.Errorf("local volume %s: not deleted while a silo's state is unreadable (%s)", id, strings.Join(bad, ", "))
	}
	sts, err := r.states()
	if err != nil {
		return err
	}
	for _, st := range sts {
		for _, v := range st.Volumes {
			if v.HostPath == "" && v.ID == id {
				return fmt.Errorf("local volume %s: silo %s still has it", id, st.ID)
			}
		}
	}
	lv := LocalVolumeLV(id)
	present, err := r.lvExists(ctx, lv)
	if err != nil || !present {
		return err
	}
	return r.runPool(ctx, "lvremove", "-q", "-y", VG+"/"+lv)
}

// volumesKey is what a silo's volumes are as the VM sees them (sizes aside: a local disk keeps its size).
func volumesKey(vols []kri.Volume) string {
	parts := make([]string, 0, len(vols))
	for _, v := range vols {
		parts = append(parts, v.Name+"\x00"+v.MountPath+"\x00"+v.HostPath+"\x00"+v.ID)
	}
	slices.Sort(parts)
	return strings.Join(parts, "\x01")
}

// lvMissing is lvs's own "not found". Any other failure is not that: the volume may be there.
func lvMissing(out []byte, err error) bool {
	msg := string(out)
	if err != nil {
		msg += " " + err.Error()
	}
	return strings.Contains(msg, "Failed to find logical volume")
}

// lvExists reports whether a logical volume is there. Absent is only a clean "not found".
// A failed lvs is an error, never "no volume".
func (r *Runtime) lvExists(ctx context.Context, lv string) (bool, error) {
	out, err := r.Host.Run(ctx, "lvs", "--noheadings", VG+"/"+lv)
	if err == nil {
		if len(strings.TrimSpace(string(out))) == 0 {
			return false, fmt.Errorf("lvs %s/%s returned nothing", VG, lv)
		}
		return true, nil
	}
	if lvMissing(out, err) { // a clean not found
		return false, nil
	}
	return false, fmt.Errorf("lvs %s/%s: %w", VG, lv, err)
}

// applyLayout makes what a layout needs on the host and writes the units: new local disks (an LV
// that's there is kept: its data stays), the virtiofsd units (a share no longer there loses its
// unit), the VMM's unit. old is the layout before ("" root: none).
func (r *Runtime) applyLayout(ctx context.Context, st State, old, l Layout) error {
	n := NamesFor(st.ID)
	for _, d := range l.Disks {
		if id, _ := strings.CutPrefix(d.LV, LocalVolumePrefix); !validVolumeID(id) {
			return fmt.Errorf("volume %s: no local Volume named for it (%q)", d.Name, id)
		}
		present, err := r.lvExists(ctx, d.LV)
		if err != nil { // a failed lvs is not "no volume"
			return fmt.Errorf("volume %s: %w", d.Name, err)
		}
		if present {
			continue
		}
		size := d.SizeBytes
		if size <= 0 {
			size = DefaultVolumeBytes
		}
		if err := r.fits(ctx, "volume "+d.Name, size); err != nil {
			return err
		}
		if err := r.runPool(ctx, "lvcreate", "-q", "-T", VG+"/"+ThinPool, "-V", strconv.FormatInt((size+(1<<20)-1)>>20, 10)+"m", "-n", d.LV); err != nil {
			return err
		}
	}
	keep := map[string]bool{}
	if len(l.Shares) > 0 {
		if err := r.run(ctx, "install", "-d", "-m", "0750", "-o", "root", "-g", VMMUser, n.Dir+"/vfs"); err != nil {
			return err
		}
	}
	vfsd := r.VirtiofsdPath()
	for _, s := range l.Shares {
		keep[s.Unit] = true
		if err := r.Host.WriteFile("/etc/systemd/system/"+s.SocketUnit, []byte(VirtiofsdSocketUnit(n, s)), 0o644); err != nil {
			return err
		}
		if err := r.Host.WriteFile("/etc/systemd/system/"+s.Unit, []byte(VirtiofsdUnit(n, s, vfsd)), 0o644); err != nil {
			return err
		}
	}
	for _, s := range old.Shares {
		if !keep[s.Unit] {
			_, _ = r.Host.Run(ctx, "systemctl", "stop", s.SocketUnit, s.Unit)
			_ = r.Host.RemoveAll("/etc/systemd/system/" + s.SocketUnit)
			_ = r.Host.RemoveAll("/etc/systemd/system/" + s.Unit)
		}
	}
	if err := r.Host.WriteFile("/etc/systemd/system/"+n.Unit, []byte(UnitFor(n, st.cpus(), st.memMiB(), st.MaxMiB, r.Firmware(), st.MAC, l)), 0o644); err != nil {
		return err
	}
	return r.run(ctx, "systemctl", "daemon-reload")
}

// DefaultVolumeBytes is a local volume's size when it gives none.
const DefaultVolumeBytes = 10 << 30

// SetVolumes implements kri.VolumeSetter.
func (r *Runtime) SetVolumes(ctx context.Context, id kri.ID, vols []kri.Volume) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.state(id)
	if !ok {
		return false, fmt.Errorf("%s: %w", id, kri.ErrNotFound)
	}
	if volumesKey(st.Volumes) == volumesKey(vols) {
		return false, nil
	}
	n := NamesFor(id)
	if _, up := r.vmm(ctx, n); up {
		return true, nil
	}
	old := st.layout()
	st.Volumes = vols
	if err := r.applyLayout(ctx, st, old, st.layout()); err != nil {
		return false, fmt.Errorf("volumes of %s: %w", id, err)
	}
	return false, r.saveState(st)
}

// MountGuestVolumes implements kri.GuestVolumes: the guest mounts the silo's volumes now, and at
// every boot from then on.
func (r *Runtime) MountGuestVolumes(ctx context.Context, id kri.ID) error {
	st, ok := r.state(id)
	if !ok {
		return fmt.Errorf("%s: %w", id, kri.ErrNotFound)
	}
	l := st.layout()
	if len(l.Disks) == 0 && len(l.Shares) == 0 {
		return nil
	}
	var out strings.Builder
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	code, err := r.Exec(cctx, id, kri.ExecRequest{Command: []string{"sh", "-c", GuestMountScript(l)}, Stdout: &out, Stderr: &out})
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("exit %d: %s", code, strings.TrimSpace(out.String()))
	}
	return r.noteGuestSizes(ctx, id, st)
}

// noteGuestSizes records the sizes of the VM's local Volumes' LVs its guest just mounted, and grew
// its filesystems to: what it can use until its next boot (GrowLocalVolume's usable).
func (r *Runtime) noteGuestSizes(ctx context.Context, id kri.ID, st State) error {
	sizes := map[string]int64{}
	for _, v := range st.Volumes {
		if v.HostPath == "" && validVolumeID(v.ID) {
			if n, err := r.lvBytes(ctx, LocalVolumeLV(v.ID)); err == nil {
				sizes[v.ID] = n
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cur, ok := r.state(id)
	if !ok || maps.Equal(cur.GuestSizes, sizes) {
		return nil
	}
	cur.GuestSizes = sizes
	return r.saveState(cur)
}

// lvBytes is an LV's size in bytes.
func (r *Runtime) lvBytes(ctx context.Context, lv string) (int64, error) {
	out, err := r.Host.Run(ctx, "lvs", "--noheadings", "--units", "b", "--nosuffix", "-o", "lv_size", VG+"/"+lv)
	if err != nil {
		return 0, fmt.Errorf("lvs %s/%s: %w", VG, lv, err)
	}
	return strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
}

// GrowLocalVolume implements kri.LocalVolumeGrower: lvextend to sizeBytes (rounded up to MiB),
// never shrinking it. A VM using it, running, sees the new size at its next boot (its guest grows
// the filesystem then, GuestMountScript): until then usable is the size its guest last mounted.
func (r *Runtime) GrowLocalVolume(ctx context.Context, id string, sizeBytes int64) (int64, error) {
	if !validVolumeID(id) {
		return 0, fmt.Errorf("local volume %q: not a Volume's name", id)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	lv := LocalVolumeLV(id)
	present, err := r.lvExists(ctx, lv)
	if err != nil {
		return 0, err
	}
	if !present {
		return 0, fmt.Errorf("local volume %s: %w", id, kri.ErrNotFound)
	}
	cur, err := r.lvBytes(ctx, lv)
	if err != nil {
		return 0, err
	}
	if cur < sizeBytes {
		if err := r.fits(ctx, "volume "+id, sizeBytes-cur); err != nil {
			return 0, err
		}
		if err := r.runPool(ctx, "lvextend", "-q", "-L", strconv.FormatInt((sizeBytes+(1<<20)-1)>>20, 10)+"m", VG+"/"+lv); err != nil {
			return 0, err
		}
		if cur, err = r.lvBytes(ctx, lv); err != nil {
			return 0, err
		}
	}
	sts, err := r.states()
	if err != nil {
		return 0, err
	}
	for _, st := range sts {
		for _, v := range st.Volumes {
			if v.HostPath != "" || v.ID != id {
				continue
			}
			if _, up := r.vmm(ctx, NamesFor(st.ID)); up {
				return st.GuestSizes[id], nil // its filesystem grows at the VM's next boot
			}
		}
	}
	return cur, nil // no VM runs on it: the next one to mount it grows its filesystem first
}

var (
	_ kri.VolumeSetter = (*Runtime)(nil)
	_ kri.GuestVolumes = (*Runtime)(nil)
)

// VolumesOf is what the VM's layout has (its volumes), and whether its state could be read:
// SetVolumes changes it once the VM is stopped.
func (r *Runtime) VolumesOf(id kri.ID) ([]kri.Volume, bool) {
	st, ok, err := r.readState(id)
	return st.Volumes, ok && err == nil
}
