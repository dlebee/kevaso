package provider

import (
	"context"
	"errors"
	"slices"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/ksi"
)

// expand grows a Volume's data to its spec.size (its claim grew: Claims): at its provider (KSI
// ExpandVolume), then, when the provider says so, its filesystem where it is mounted (the agent
// there, status.nodeExpansion); a local one on its host (its agent: expandLocal). Data not made yet
// is made at the new size.
func (c *VolumeData) expand(ctx context.Context, vol *v1.StorageVolume, poll time.Duration) (engine.Result, error) {
	want := vol.Spec.Size
	set := func(mutate func(*v1.StorageVolumeStatus)) error {
		return SetVolumeStatus(ctx, c.Client, vol.Name, mutate)
	}
	done := func(msg string) error {
		return set(func(st *v1.StorageVolumeStatus) {
			st.Capacity, st.NodeExpansion, st.ResizeNote, st.Message = want, "", "", msg
		})
	}
	if vol.Spec.Class == v1.VolumeLocal {
		return c.expandLocal(ctx, vol)
	}
	if vol.Status.Handle == "" {
		return engine.Result{}, done("") // no data yet: it is made at spec.size
	}
	if vol.Status.NodeExpansion == want {
		if c.grownWhereMounted(vol, want) {
			return engine.Result{}, done("grown to " + want)
		}
		return engine.Result{}, nil // its silo's host says (a Silo change maps here)
	}
	p, _, ok := c.Plugins.Storage(vol.Spec.Class)
	if !ok {
		return engine.Result{RequeueAfter: 30 * time.Second}, set(func(st *v1.StorageVolumeStatus) {
			st.Message = "growing it to " + want + " needs the provider serving " + vol.Spec.Class
		})
	}
	n, err := v1.ParseBytes(want)
	if err != nil {
		return engine.Result{}, err
	}
	ex, err := p.Conn.ExpandVolume(ctx, ksi.VolumeRef{Class: vol.Spec.Class, Handle: vol.Status.Handle}, n)
	switch {
	case errors.Is(err, driver.ErrUnsupported):
		return engine.Result{RequeueAfter: time.Minute}, set(func(st *v1.StorageVolumeStatus) {
			st.Message = "its provider can't grow volumes (no ExpandVolume): it stays at " + v1.VolumeCapacity(vol)
		})
	case errors.Is(err, driver.ErrInProgress):
		return engine.Result{RequeueAfter: poll}, set(func(st *v1.StorageVolumeStatus) { st.Message = "growing it to " + want })
	case err != nil:
		return engine.Result{RequeueAfter: poll}, set(func(st *v1.StorageVolumeStatus) { st.Message = "growing it to " + want + ": " + err.Error() })
	}
	if ex.NodeExpansion {
		return engine.Result{}, set(func(st *v1.StorageVolumeStatus) {
			st.NodeExpansion, st.Message = want, "its provider grew it to "+want+"; its filesystem grows where it is mounted (now, or at its next mount)"
		})
	}
	return engine.Result{}, done("grown to " + want)
}

// grownWhereMounted says a silo using vol's claim says its host grew the filesystem to size.
func (c *VolumeData) grownWhereMounted(vol *v1.StorageVolume, size string) bool {
	r := vol.Spec.ClaimRef
	if r == nil || c.Silos == nil {
		return false
	}
	for _, o := range c.Silos.List() {
		s := o.(*v1.Silo)
		if s.Namespace != r.Namespace {
			continue
		}
		for _, vs := range s.Status.Volumes {
			if vs.Claim == r.Name && vs.FilesystemSize == size {
				return true
			}
		}
	}
	return false
}

// ApplyOnRestart is the resize note of a grow its silo sees only at its next boot.
const ApplyOnRestart = "applies on restart"

// expandLocal: a local Volume's data is grown by its host's agent, which lists the size it has
// (Host status.localVolumes): grown once that says so. No data made yet: made at the new size.
func (c *VolumeData) expandLocal(ctx context.Context, vol *v1.StorageVolume) (engine.Result, error) {
	want := vol.Spec.Size
	if vol.Status.Host == "" {
		return engine.Result{}, SetVolumeStatus(ctx, c.Client, vol.Name, func(st *v1.StorageVolumeStatus) { st.Capacity, st.ResizeNote = want, "" })
	}
	var h v1.Host
	if err := c.Client.Get(ctx, "Host", "", vol.Status.Host, &h); err != nil {
		return engine.Result{RequeueAfter: time.Minute}, nil // gone, or not readable now: its host grows it when it can
	}
	if r := h.Status.LocalVolumes; r != nil && bytesOf(r.Sizes[vol.Name]) >= bytesOf(want) {
		return engine.Result{}, SetVolumeStatus(ctx, c.Client, vol.Name, func(st *v1.StorageVolumeStatus) {
			st.Capacity, st.ResizeNote, st.Message = want, "", "grown to "+want+" on "+vol.Status.Host
		})
	}
	if r := h.Status.LocalVolumes; r != nil && slices.Contains(r.OnRestart, vol.Name) {
		return engine.Result{}, SetVolumeStatus(ctx, c.Client, vol.Name, func(st *v1.StorageVolumeStatus) {
			st.ResizeNote, st.Message = ApplyOnRestart, "grown to "+want+" on "+vol.Status.Host+": its silo sees it from its next boot (a microVM grows its filesystem then)"
		})
	}
	return engine.Result{}, SetVolumeStatus(ctx, c.Client, vol.Name, func(st *v1.StorageVolumeStatus) {
		st.Message = "growing it to " + want + " on " + vol.Status.Host + " (its agent does)"
	})
}
