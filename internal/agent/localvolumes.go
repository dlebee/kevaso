package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"kevaso.com/core/api/client"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
)

// LocalVolumesEvery is how often the agent lists the local Volumes its runtimes hold (and deletes
// the data of those being deleted); a Volume changing looks sooner.
const LocalVolumesEvery = 10 * time.Second

// localVolume is the local Volume of a silo's claim volume v here: the Volume bound to that claim
// (its namespace and name), Bound, its data on this host (the control plane places it once, on
// the first host a silo using it runs on: Volume.status.host). why says what it waits for.
func (a *Agent) localVolume(s *v1.Silo, v v1.Volume) (vol *v1.StorageVolume, why string) {
	if a.volumes == nil {
		return nil, "this host doesn't watch Volumes"
	}
	var found []*v1.StorageVolume
	for _, o := range a.volumes.List() {
		x := o.(*v1.StorageVolume)
		if r := x.Spec.ClaimRef; r != nil && r.Namespace == s.Namespace && r.Name == v.Claim {
			found = append(found, x)
		}
	}
	switch len(found) {
	case 0:
		return nil, "waiting for claim " + v.Claim + " to be bound to a Volume"
	case 1:
	default:
		names := make([]string, len(found))
		for i, x := range found {
			names[i] = x.Name
		}
		slices.Sort(names)
		return nil, "claim " + v.Claim + " is bound to more than one Volume (" + strings.Join(names, ", ") + "): waiting for the control plane to release the old one"
	}
	vol = found[0]
	switch {
	case vol.DeletionTimestamp != nil:
		return nil, "volume " + v.Name + ": its Volume " + vol.Name + " is being deleted"
	case vol.Spec.Class != v1.VolumeLocal:
		return nil, fmt.Sprintf("volume %s: its Volume %s is on class %s, not local", v.Name, vol.Name, vol.Spec.Class)
	case vol.Status.Host == "":
		return nil, "waiting for volume " + v.Name + " (Volume " + vol.Name + ") to be placed on " + a.HostName
	case vol.Status.Host != a.HostName:
		return nil, fmt.Sprintf("volume %s: its data (Volume %s) is on %s, not here", v.Name, vol.Name, vol.Status.Host)
	case vol.Status.Phase != v1.VolumeBound:
		return nil, fmt.Sprintf("volume %s: its Volume %s is %s: %s", v.Name, vol.Name, vol.Status.Phase, vol.Status.Message)
	}
	return vol, ""
}

// runLocalVolumes keeps the Host's list of the local Volumes this host holds, and deletes the
// data of the ones being deleted that are this host's: their Volume then goes (VolumeData). Only
// while this agent trusts its control plane: a deletion is final.
func (a *Agent) runLocalVolumes(ctx context.Context) {
	ticks := a.tick(ctx, LocalVolumesEvery)
	const unwritten = "\x00"
	said := unwritten
	wroteTo := a.watermark().mark().histories
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
		case <-a.volumesKick:
		}
		if h := a.watermark().mark().histories; h != wroteTo { // another store: its Host is written again
			wroteTo, said = h, unwritten
		}
		if a.watermark().blocked() {
			continue
		}
		a.deleteVolumes(ctx)
		a.wipeGoneVolumes(ctx)
		a.growLocalVolumes(ctx)
		said = a.reportLocalVolumes(ctx, said)
	}
}

// heldLocal is what each runtime that keeps local Volumes holds; ok is false when one can't say
// (a partial list is never "this host holds nothing").
func (a *Agent) heldLocal(ctx context.Context) (held map[string][]string, ok bool) {
	held = map[string][]string{}
	for name, rt := range a.Runtimes {
		lv, is := rt.(kri.LocalVolumes)
		if !is {
			continue
		}
		ids, err := lv.ListLocalVolumes(ctx)
		if err != nil {
			a.log("listing the local Volumes of %s: %v", name, err)
			return nil, false
		}
		held[name] = ids
	}
	return held, true
}

// reportLocalVolumes writes the Host's LocalVolumes when they changed since said.
func (a *Agent) reportLocalVolumes(ctx context.Context, said string) string {
	held, ok := a.heldLocal(ctx)
	if !ok {
		return said
	}
	var all []string
	for _, ids := range held {
		all = append(all, ids...)
	}
	slices.Sort(all)
	all = slices.Compact(all)
	kept, _, _ := a.watermark().state()
	sizes := map[string]string{}
	a.localSizes.Range(func(k, v any) bool {
		if slices.Contains(all, k.(string)) {
			sizes[k.(string)] = strconv.FormatInt(v.(int64), 10)
		}
		return true
	})
	if len(sizes) == 0 {
		sizes = nil
	}
	var onRestart []string
	a.onRestart.Range(func(k, _ any) bool {
		if slices.Contains(all, k.(string)) {
			onRestart = append(onRestart, k.(string))
		}
		return true
	})
	slices.Sort(onRestart)
	now := kept.History + "\n" + strings.Join(all, ",") + "\n" + fmt.Sprint(sizes) + "\n" + strings.Join(onRestart, ",")
	if now == said {
		return said
	}
	var h v1.Host
	if err := a.Client.Get(ctx, "Host", "", a.HostName, &h); err != nil {
		return said
	}
	h.Status.LocalVolumes = &v1.HostLocalVolumes{History: kept.History, Held: all, Sizes: sizes, OnRestart: onRestart}
	if err := a.Client.UpdateStatus(ctx, &h); err != nil {
		return said
	}
	return now
}

// deleteVolumes deletes the data of the local Volumes being deleted whose data is on this host.
// A runtime refuses while a silo of it still has the Volume (it waits for that silo to go).
func (a *Agent) deleteVolumes(ctx context.Context) {
	if a.volumes == nil {
		return
	}
	var gone []*v1.StorageVolume
	for _, o := range a.volumes.List() {
		vol := o.(*v1.StorageVolume)
		if vol.DeletionTimestamp != nil && vol.Spec.Class == v1.VolumeLocal && vol.Status.Host == a.HostName {
			gone = append(gone, vol)
		}
	}
	if len(gone) == 0 {
		return
	}
	held, ok := a.heldLocal(ctx)
	if !ok {
		return
	}
	for name, ids := range held {
		lv := a.Runtimes[name].(kri.LocalVolumes)
		for _, vol := range gone {
			if !slices.Contains(ids, vol.Name) {
				continue
			}
			if err := lv.DeleteLocalVolume(ctx, vol.Name); err != nil {
				if _, logged := a.volumeDeleteLogged.LoadOrStore(vol.Name, err.Error()); !logged {
					a.log("deleting Volume %s's data on %s: %v", vol.Name, name, err)
				}
				continue
			}
			a.volumeDeleteLogged.Delete(vol.Name)
			a.log("deleted Volume %s's data on %s: the Volume is being deleted", vol.Name, name)
		}
	}
}

// KnownLocalVolumesFile is where a worker keeps the local Volumes it held for its own host, each
// with the history it trusted then, next to its control-plane watermark (kevasod --data).
const KnownLocalVolumesFile = "local-volumes.json"

// knownLocal is that file: Volume name → history. Its zero value (no path) keeps them in memory.
type knownLocal struct {
	mu      sync.Mutex
	loaded  bool
	path    string
	entries map[string]string
}

// knownLocalFile is KnownLocalVolumesFile beside the watermark's file ("": none kept).
func (a *Agent) knownLocalFile() string {
	if w := a.watermark(); w != nil && w.path != "" {
		return filepath.Join(filepath.Dir(w.path), KnownLocalVolumesFile)
	}
	return ""
}

// loadLocked reads the file once. Unreadable: nothing in it is known, so nothing is wiped for it.
func (k *knownLocal) loadLocked(a *Agent) {
	if k.loaded {
		return
	}
	k.loaded, k.path, k.entries = true, a.knownLocalFile(), map[string]string{}
	if k.path == "" {
		return
	}
	b, err := os.ReadFile(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil {
		err = json.Unmarshal(b, &k.entries)
	}
	if err != nil {
		a.log("known local Volumes %s: %v: none is wiped until it is held and seen again", k.path, err)
		k.entries = map[string]string{}
	}
}

func (k *knownLocal) writeLocked() error {
	if k.path == "" {
		return nil
	}
	b, err := json.Marshal(k.entries)
	if err != nil {
		return err
	}
	return (&deletesLog{path: k.path}).writeBytes(b)
}

// knowHeld records the held local Volumes the store has placed on this host, under the history
// trusted now, and forgets the ones no longer held. A Volume is recorded under a history only once
// the store, answering under that history, has it placed here: the cache alone can still list a
// Volume of the history before a restore (it is relisted after the switch), and recording that one
// under the restored history would make its data look deleted under it, so wiped (the restore's
// "local volume data kept" broken).
func (a *Agent) knowHeld(ctx context.Context, held []string) {
	k := &a.knownLocal
	k.mu.Lock()
	k.loadLocked(a)
	changed := false
	for name := range k.entries {
		if !slices.Contains(held, name) {
			delete(k.entries, name)
			changed = true
		}
	}
	m := a.watermark().mark()
	hist := a.watermark().history()
	var check []string
	for _, name := range held {
		o, ok := a.volumes.Get("", name)
		if !ok || o.(*v1.StorageVolume).Status.Host != a.HostName {
			continue
		}
		if was, known := k.entries[name]; known && was == hist {
			continue
		}
		check = append(check, name)
	}
	k.mu.Unlock()
	var confirmed []string
	for _, name := range check { // asked of the store, not under the lock
		var vol v1.StorageVolume
		if err := a.Client.Get(ctx, "Volume", "", name, &vol); err == nil && vol.Status.Host == a.HostName {
			confirmed = append(confirmed, name)
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if a.watermark().acceptedSince(m) { // the answers are of hist: nothing switched or was refused since
		for _, name := range confirmed {
			k.entries[name], changed = hist, true
		}
	}
	if changed {
		if err := k.writeLocked(); err != nil {
			a.log("known local Volumes %s: %v", k.path, err)
		}
	}
}

// wipeGoneVolumes deletes the data this host holds of local Volumes that are gone: a Volume it
// held for this host under the history it trusts now, which the store, answering under that same
// history, no longer has (deleted while this host was removed or away: the owner's rule, its data
// was assumed gone with the host). Data of a Volume never seen here, or seen under another history
// (a restore older than it), is never wiped: local data is not a restore's to delete.
func (a *Agent) wipeGoneVolumes(ctx context.Context) {
	if a.volumes == nil {
		return
	}
	held, ok := a.heldLocal(ctx)
	if !ok {
		return
	}
	var all []string
	for _, ids := range held {
		all = append(all, ids...)
	}
	a.knowHeld(ctx, all)
	hist := a.watermark().history()
	k := &a.knownLocal
	for name, ids := range held {
		lv := a.Runtimes[name].(kri.LocalVolumes)
		for _, id := range ids {
			k.mu.Lock()
			seenUnder, known := k.entries[id]
			k.mu.Unlock()
			if !known || seenUnder != hist {
				continue
			}
			if _, inCache := a.volumes.Get("", id); inCache {
				continue
			}
			m := a.watermark().mark()
			var vol v1.StorageVolume
			err := a.Client.Get(ctx, "Volume", "", id, &vol)
			if !client.IsNotFound(err) || !a.watermark().acceptedSince(m) {
				continue // there, unreadable, or an answer this host can't act on
			}
			if err := lv.DeleteLocalVolume(ctx, id); err != nil {
				a.log("wiping the data of Volume %s on %s (the Volume is gone): %v", id, name, err)
				continue
			}
			a.log("wiped the data of Volume %s on %s: the Volume is gone (deleted while this host was away or removed)", id, name)
			k.mu.Lock()
			delete(k.entries, id)
			if err := k.writeLocked(); err != nil {
				a.log("known local Volumes %s: %v", k.path, err)
			}
			k.mu.Unlock()
		}
	}
}

// claimVolume is the Volume bound to claim ns/name (nil: none, or more than one).
func (a *Agent) claimVolume(ns, claim string) *v1.StorageVolume {
	if a.volumes == nil {
		return nil
	}
	var found *v1.StorageVolume
	for _, o := range a.volumes.List() {
		x := o.(*v1.StorageVolume)
		if r := x.Spec.ClaimRef; r != nil && r.Namespace == ns && r.Name == claim {
			if found != nil {
				return nil
			}
			found = x
		}
	}
	return found
}

// growFilesystem grows the ext4 this host made on a provider volume's device, mounted here, to the
// size its Volume's provider grew it to (status.nodeExpansion), once the kernel sees the device at
// that size (a SCSI device is asked to rescan), and says so on the silo (filesystemSize): the
// control plane then has the Volume, and its claim, at the new capacity.
func (a *Agent) growFilesystem(ctx context.Context, s *v1.Silo, v v1.Volume, vs v1.VolumeStatus) error {
	if v.Claim == "" || a.Host == nil {
		return nil
	}
	vol := a.claimVolume(s.Namespace, v.Claim)
	if vol == nil || vol.Status.NodeExpansion == "" || vs.FilesystemSize == vol.Status.NodeExpansion {
		return nil
	}
	want, err := v1.ParseBytes(vol.Status.NodeExpansion)
	if err != nil {
		return err
	}
	if out, _, _ := a.run(ctx, "blkid", "-p", "-o", "value", "-s", "TYPE", vs.Device); strings.TrimSpace(out) != "ext4" {
		return fmt.Errorf("%s isn't the ext4 this host made (%q): not growing it", vs.Device, strings.TrimSpace(out))
	}
	size := func() int64 {
		out, _, err := a.run(ctx, "blockdev", "--getsize64", vs.Device)
		if err != nil {
			return 0
		}
		n, _ := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
		return n
	}
	if size() < want { // the kernel may not have seen the provider's grow yet
		_, _, _ = a.run(ctx, "sh", "-c", `d=$(basename "$(readlink -f "$1")"); [ -w /sys/class/block/$d/device/rescan ] && echo 1 > /sys/class/block/$d/device/rescan; true`, "rescan", vs.Device)
		if size() < want {
			return fmt.Errorf("%s isn't %s yet as this host sees it (waiting for the device to grow)", vs.Device, vol.Status.NodeExpansion)
		}
	}
	if _, _, err := a.run(ctx, "resize2fs", vs.Device); err != nil {
		return err
	}
	a.log("grew the filesystem of volume %s of %s/%s to %s (%s)", v.Name, s.Namespace, s.Name, vol.Status.NodeExpansion, vs.Device)
	grown, name := vol.Status.NodeExpansion, v.Name
	return a.setStatus(ctx, s, func(st *v1.SiloStatus) {
		for i := range st.Volumes {
			if st.Volumes[i].Name == name {
				st.Volumes[i].FilesystemSize = grown
			}
		}
	})
}

// growLocalVolumes grows the local Volumes on this host whose spec.size went past what they have
// (their claim grew, its class allowing it): each runtime holding one grows it, and the size the
// silo using it can use is listed on the Host (status.localVolumes.sizes), which completes the
// grow (VolumeData). A size not usable yet (a VM's guest grows its filesystem at its next boot) is
// listed as it is, and grown again on the next look.
func (a *Agent) growLocalVolumes(ctx context.Context) {
	if a.volumes == nil {
		return
	}
	var grow []*v1.StorageVolume
	for _, o := range a.volumes.List() {
		vol := o.(*v1.StorageVolume)
		if vol.Spec.Class == v1.VolumeLocal && vol.Status.Host == a.HostName && vol.DeletionTimestamp == nil &&
			v1.VolumeCapacity(vol) != vol.Spec.Size {
			grow = append(grow, vol)
		}
	}
	if len(grow) == 0 {
		return
	}
	held, ok := a.heldLocal(ctx)
	if !ok {
		return
	}
	for name, ids := range held {
		g, can := a.Runtimes[name].(kri.LocalVolumeGrower)
		for _, vol := range grow {
			if !slices.Contains(ids, vol.Name) {
				continue
			}
			want, err := v1.ParseBytes(vol.Spec.Size)
			if err != nil {
				continue
			}
			if !can {
				a.log("Volume %s: %s can't grow a local volume", vol.Name, name)
				continue
			}
			usable, err := g.GrowLocalVolume(ctx, vol.Name, want)
			if err != nil {
				a.log("growing Volume %s on %s to %s: %v", vol.Name, name, vol.Spec.Size, err)
				continue
			}
			if usable < want {
				a.onRestart.Store(vol.Name, true)
			} else {
				a.onRestart.Delete(vol.Name)
			}
			if was, _ := a.localSizes.Swap(vol.Name, usable); was != usable {
				a.log("Volume %s on %s: grown to %s; its silo can use %d bytes now", vol.Name, name, vol.Spec.Size, usable)
			}
		}
	}
}
