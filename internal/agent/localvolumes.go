package agent

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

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
	now := kept.History + "\n" + strings.Join(all, ",")
	if now == said {
		return said
	}
	var h v1.Host
	if err := a.Client.Get(ctx, "Host", "", a.HostName, &h); err != nil {
		return said
	}
	h.Status.LocalVolumes = &v1.HostLocalVolumes{History: kept.History, Held: all}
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
