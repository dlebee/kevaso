package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/hostexec"
	"kevaso.com/core/internal/moves"
	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/ksi"
)

// DefaultVolumesDir is where provider volumes are mounted: DIR/SILO-UID/VOLUME.
const DefaultVolumesDir = "/var/lib/kevaso/volumes"

func (a *Agent) volumesDir() string {
	if a.VolumesDir != "" {
		return a.VolumesDir
	}
	return DefaultVolumesDir
}

// VolumePath is where a silo's provider volume is mounted on its host.
func (a *Agent) VolumePath(uid, name string) string { return path.Join(a.volumesDir(), uid, name) }

func (a *Agent) run(ctx context.Context, name string, args ...string) (string, int, error) {
	var out, errb bytes.Buffer
	code, err := a.Host.Run(ctx, hostexec.Cmd{Name: name, Args: args, Stdout: &out, Stderr: &errb})
	if err != nil {
		return "", code, fmt.Errorf("%s: %w", name, err)
	}
	if code != 0 {
		return out.String(), code, fmt.Errorf("%s %s: exit %d: %s", name, strings.Join(args, " "), code, strings.TrimSpace(errb.String()))
	}
	return out.String(), 0, nil
}

// nodeFor is the plugin node side on this host that mounts a storage class (reach mount).
func (a *Agent) nodeFor(class string) (ksi.Node, bool) {
	if a.Nodes == nil {
		return nil, false
	}
	p, c, ok := a.Nodes.Storage(class)
	if !ok || !c.Mounted() {
		return nil, false
	}
	return p.Conn, true
}

// nodeMount is what the node side is asked to mount, or unmount, for a silo's volume.
func (a *Agent) nodeMount(uid string, vs v1.VolumeStatus) ksi.NodeMount {
	return ksi.NodeMount{Class: vs.Class, Handle: vs.Handle, ID: uid + "/" + vs.Name, Path: a.VolumePath(uid, vs.Name)}
}

// mountVolumes makes the silo's provider volumes ready on this host: attached (the control plane
// does that), formatted once, mounted; or, for a mount-reach class, mounted by the plugin's node
// side here. ready is false while one isn't there yet (msg says which).
func (a *Agent) mountVolumes(ctx context.Context, s *v1.Silo) (vols []kri.Volume, ready bool, msg string, err error) {
	byName := map[string]v1.VolumeStatus{}
	for _, vs := range s.Status.Volumes {
		byName[vs.Name] = vs
	}
	for _, v := range s.Spec.Volumes {
		size, _ := v1.ParseBytes(v.Size)
		kv := kri.Volume{Name: v.Name, MountPath: v.MountPath, SizeBytes: size}
		if v.Class == v1.VolumeLocal {
			// The claim's Volume, its data on this host: the runtime keeps it under the Volume's
			// name (made on first use), never the silo's.
			vol, why := a.localVolume(s, v)
			if vol == nil {
				return nil, false, why, nil
			}
			kv.ID = vol.Name
			if n, err := v1.ParseBytes(vol.Spec.Size); err == nil && n > 0 {
				kv.SizeBytes = n // the Volume's: a claim grown since the silo was written asks for more
			}
			vols = append(vols, kv)
			continue
		}
		vs, ok := byName[v.Name]
		if n, mounts := a.nodeFor(v.Class); mounts {
			dir, ready, msg, err := a.mountByNode(ctx, s, n, vs, ok)
			if !ready || err != nil {
				return nil, false, msg, err
			}
			kv.HostPath = dir
			vols = append(vols, kv)
			continue
		}
		switch {
		case ok && vs.AttachedTo == a.HostName && vs.Handle != "" && vs.Device == "":
			// The control plane says it's here, with nothing attached: a mount class.
			return nil, false, "no plugin on " + a.HostName + " mounts storage class " + v.Class + " (is its node side running?)", nil
		case a.Host == nil:
			return nil, false, "this host can't mount provider volumes", nil
		case !ok || vs.AttachedTo != a.HostName || vs.Device == "":
			m := "waiting for volume " + v.Name + " to be attached"
			if ok && vs.Message != "" {
				m += " (" + vs.Message + ")"
			}
			return nil, false, m, nil
		}
		dir := a.VolumePath(s.UID, v.Name)
		if !a.mountedAt(ctx, dir) {
			if ok, why, err := a.mayMountHere(ctx, s, vs); err != nil || !ok {
				return nil, false, why, err
			}
		}
		if err := a.mount(ctx, v.Class, vs.Device, dir); err != nil {
			if err == errNoDevice {
				return nil, false, "waiting for " + vs.Device + " to appear", nil
			}
			return nil, false, "", fmt.Errorf("volume %s: %w", v.Name, err)
		}
		kv.HostPath = dir
		vols = append(vols, kv)
		if err := a.growFilesystem(ctx, s, v, vs); err != nil {
			a.log("silo %s/%s: volume %s: growing its filesystem: %v (tried again on the next look)", s.Namespace, s.Name, v.Name, err)
		}
		if !vs.Mounted {
			name := v.Name
			if err := a.setStatus(ctx, s, func(st *v1.SiloStatus) {
				for i := range st.Volumes {
					if st.Volumes[i].Name == name {
						st.Volumes[i].Mounted = true
					}
				}
			}); err != nil {
				return nil, false, "", err
			}
		}
	}
	return vols, true, "", nil
}

// mountByNode has the plugin's node side mount a mount-reach volume at the silo's volume path,
// once the control plane says it's this host's (the old host let go), and records it's mounted.
func (a *Agent) mountByNode(ctx context.Context, s *v1.Silo, n ksi.Node, vs v1.VolumeStatus, known bool) (string, bool, string, error) {
	if !known || vs.Handle == "" || vs.AttachedTo != a.HostName {
		m := "waiting for volume " + vs.Name + " to be ready for " + a.HostName
		if !known {
			m = "waiting for the volume to be created"
		} else if vs.Message != "" {
			m += " (" + vs.Message + ")"
		}
		return "", false, m, nil
	}
	m := a.nodeMount(s.UID, vs)
	if done, _ := a.nodeMounts.Load(m.Path); done != m.Handle || !vs.Mounted || !a.nodeMounted(ctx, m.Path) {
		if ok, why, err := a.mayMountHere(ctx, s, vs); err != nil || !ok {
			return "", false, why, err
		}
		err := n.MountVolume(ctx, m)
		if errors.Is(err, driver.ErrInProgress) {
			return "", false, "mounting volume " + vs.Name + ": " + err.Error(), nil
		}
		if err != nil {
			return "", false, "", fmt.Errorf("volume %s: %w", vs.Name, err)
		}
		a.nodeMounts.Store(m.Path, m.Handle)
	}
	if !vs.Mounted {
		if err := a.setStatus(ctx, s, func(st *v1.SiloStatus) {
			for i := range st.Volumes {
				if st.Volumes[i].Name == vs.Name {
					st.Volumes[i].Mounted = true
				}
			}
		}); err != nil {
			return "", false, "", err
		}
	}
	return m.Path, true, "", nil
}

var errNoDevice = fmt.Errorf("device not there yet")

// mayMountHere reads the stored silo before a volume of it is mounted here, and so maybe
// formatted (review, check-then-act claim 2): only the same silo, placed here, free to start
// here, not being deleted, with that volume attached here at the same device and handle, goes on.
// A cache from before a move mounts nothing; why says what it waits for.
func (a *Agent) mayMountHere(ctx context.Context, s *v1.Silo, vs v1.VolumeStatus) (ok bool, why string, err error) {
	var cur v1.Silo
	if err := a.Client.Get(ctx, "Silo", s.Namespace, s.Name, &cur); err != nil {
		return false, "", err
	}
	if cur.UID != s.UID || cur.DeletionTimestamp != nil || !moves.MayStart(&cur, a.HostName) {
		return false, "not mounting volume " + vs.Name + ": the control plane places the silo on " + strconv.Quote(cur.Status.Host) + " now", nil
	}
	for _, st := range cur.Status.Volumes {
		if st.Name == vs.Name {
			if st.AttachedTo == a.HostName && st.Device == vs.Device && st.Handle == vs.Handle {
				return true, "", nil
			}
			break
		}
	}
	return false, "not mounting volume " + vs.Name + ": the control plane doesn't say it is attached here at " + vs.Device + " now", nil
}

// mount mounts dev at dir, formatting it first only when it holds neither a filesystem nor a
// partition table: a volume that comes back (another host, a restart) is never wiped. class is
// the volume's storage class: when this host has that plugin's manifest, the device must be
// under one of its prefixes.
func (a *Agent) mount(ctx context.Context, class, dev, dir string) error {
	// K-038: checked where it is used, as root: a device can reach a silo's status other than
	// through the registry's check (K-037, K-045). Nothing runs for one that fails.
	if err := ksi.DevicePathProblem(dev); err != nil {
		return fmt.Errorf("not mounting it: %w", err)
	}
	// K-038: only a device under /dev/disk/by-id/ (where every plugin's declared prefix is, and
	// a name that stays with its disk): never the host's own disk by its kernel name.
	if !strings.HasPrefix(dev, ksi.ByID) || len(dev) == len(ksi.ByID) {
		return fmt.Errorf("not mounting %s: a volume's device is under %s", dev, ksi.ByID)
	}
	if err := a.deviceUnderPlugin(class, dev); err != nil {
		return err
	}
	if _, code, _ := a.run(ctx, "mountpoint", "-q", dir); code == 0 {
		return nil
	}
	if _, _, err := a.run(ctx, "test", "-b", dev); err != nil {
		return errNoDevice
	}
	out, code, err := a.run(ctx, "blkid", "-p", "-o", "export", "-s", "TYPE", "-s", "PTTYPE", dev)
	fs, pt := diskTags(out)
	switch {
	case code == 2 && fs == "" && pt == "": // nothing on it: a new volume
		if _, _, err := a.run(ctx, "mkfs.ext4", "-q", "-m", "0", dev); err != nil {
			return err
		}
		a.log("formatted %s (ext4): it was empty", dev)
	case code != 0:
		return fmt.Errorf("probing %s (not formatting it): %w", dev, err)
	case fs == "":
		return fmt.Errorf("%s has something on it blkid can't name: not formatting it", dev)
	}
	if _, _, err := a.run(ctx, "mkdir", "-p", dir); err != nil {
		return err
	}
	_, _, err = a.run(ctx, "mount", "-o", "noatime,nosuid,nodev", dev, dir)
	return err
}

// diskTags reads TYPE and PTTYPE from blkid -o export. A partition table with no filesystem
// is not empty: formatting it would wipe the table.
func diskTags(out string) (fs, pt string) {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"`)
		switch k {
		case "TYPE":
			fs = v
		case "PTTYPE":
			pt = v
		}
	}
	return fs, pt
}

// deviceUnderPlugin refuses a device the volume's plugin does not name. A path under
// /dev/disk/by-id/ is not enough: the host's own disks are named there too. With no plugin
// manifest on this host there is nothing further to check.
func (a *Agent) deviceUnderPlugin(class, dev string) error {
	if a.Nodes == nil || class == "" {
		return nil
	}
	prefixes, checked, err := a.Nodes.VolumeDevicePrefixes(class)
	if err != nil {
		return fmt.Errorf("not mounting %s: %w", dev, err)
	}
	if !checked {
		return nil
	}
	if err := ksi.DeviceUnder(dev, prefixes); err != nil {
		return fmt.Errorf("not mounting %s: %w", dev, err)
	}
	return nil
}

// unmountVolumes unmounts what this host mounted for a silo (by UID), and says so on the silo if
// it's still in the API, so the control plane can detach the volumes. Mount-reach volumes are
// unmounted by the plugin's node side that mounted them.
func (a *Agent) unmountVolumes(ctx context.Context, uid string, s *v1.Silo) error {
	if s != nil && s.UID == uid {
		for _, vs := range s.Status.Volumes {
			m := a.nodeMount(uid, vs)
			_, remembered := a.nodeMounts.Load(m.Path)
			if vs.AttachedTo != a.HostName || (!vs.Mounted && !remembered) {
				continue
			}
			n, ok := a.nodeFor(vs.Class)
			if !ok {
				continue
			}
			if err := n.UnmountVolume(ctx, m); err != nil {
				return fmt.Errorf("volume %s: %w", vs.Name, err)
			}
			a.nodeMounts.Delete(m.Path)
			a.log("unmounted %s (%s)", m.Path, vs.Class)
		}
	}
	if a.Host != nil {
		if err := a.unmountDirs(ctx, uid); err != nil {
			return err
		}
	}
	if s == nil || s.UID != uid {
		return nil
	}
	if _, moving := moves.Released(s.Status, a.HostName); moving {
		return nil // moving away: the release says they're unmounted, in the one write it may make
	}
	mine := false
	for _, vs := range s.Status.Volumes {
		mine = mine || (vs.Mounted && vs.AttachedTo == a.HostName)
	}
	if !mine {
		return nil
	}
	return a.setStatusAway(ctx, s, func(st *v1.SiloStatus) {
		for i := range st.Volumes {
			if st.Volumes[i].AttachedTo == a.HostName {
				st.Volumes[i].Mounted = false
			}
		}
	})
}

// mountedAt reports whether something is mounted at dir (true when this host can't say): what this
// run mounted can go behind its back (a node side or its FUSE daemon restarted), and a silo started
// on the plain folder writes onto the host's root disk.
// nodeMounted says whether a node side's mount is still at dir, from the mount table: never by
// looking at dir. A mount-reach volume whose backend is down (a JuiceFS mount without its metadata
// database) makes every look at it wait as long as the backend does, mountpoint's stat too, and
// with it the reconcile that says so on the silo (VolumesResponding). A host whose table can't be
// read is asked with mountpoint.
func (a *Agent) nodeMounted(ctx context.Context, dir string) bool {
	if a.Host == nil {
		return true
	}
	if table, err := a.Host.ReadFile("/proc/self/mountinfo"); err == nil {
		return inMountTable(table, dir)
	}
	return a.mountedAt(ctx, dir)
}

// inMountTable reports whether dir is a mount point in a /proc/PID/mountinfo table (its fifth
// field, with spaces, tabs, newlines and backslashes written as octal escapes).
func inMountTable(table []byte, dir string) bool {
	dir = path.Clean(dir)
	for _, line := range strings.Split(string(table), "\n") {
		f := strings.Fields(line)
		if len(f) > 4 && unescapeMount(f[4]) == dir {
			return true
		}
	}
	return false
}

func unescapeMount(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func (a *Agent) mountedAt(ctx context.Context, dir string) bool {
	if a.Host == nil {
		return true
	}
	_, code, _ := a.run(ctx, "mountpoint", "-q", dir)
	return code == 0
}

// unmountDirs unmounts whatever is still mounted under the silo's volume folder, then removes the
// empty mount points and the folder: never recursively (K-006). A check that can't say whether a
// folder is mounted (mountpoint not run, killed) is an error, not "not mounted": nothing is removed.
func (a *Agent) unmountDirs(ctx context.Context, uid string) error {
	dirs, _ := a.Host.Glob(path.Join(a.volumesDir(), uid, "*"))
	for _, d := range dirs {
		switch _, code, err := a.run(ctx, "mountpoint", "-q", d); code {
		case 0:
			if _, _, err := a.run(ctx, "umount", d); err != nil {
				return err
			}
			// Mounts stacked on it (a node side that mounted again): removing the folder now
			// would delete the volume's files.
			if a.mountedAt(ctx, d) {
				return fmt.Errorf("%s is still mounted after umount: not removing it (will try again)", d)
			}
			a.log("unmounted %s", d)
		case notAMountPoint:
		default:
			return fmt.Errorf("can't tell whether %s is mounted (%v): not removing it (will try again)", d, err)
		}
	}
	if len(dirs) == 0 {
		return nil
	}
	for _, d := range dirs {
		if _, _, err := a.run(ctx, "rmdir", d); err != nil {
			return fmt.Errorf("%s isn't empty after its unmount: left as it is (%v)", d, err)
		}
	}
	_, _, err := a.run(ctx, "rmdir", path.Join(a.volumesDir(), uid))
	return err
}

// notAMountPoint is mountpoint's exit code for a folder that isn't one (util-linux).
const notAMountPoint = 32

// volumeWait is how soon to look again while a volume isn't there yet.
const volumeWait = 3 * time.Second
