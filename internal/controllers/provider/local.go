package provider

import (
	"context"
	"slices"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/engine"
)

// LocalPlacement records where a local Volume's data is (its status.host): the host the first
// silo using its claim is placed on, once. From then on the scheduler places every silo naming the
// claim there, and only that host's agent makes, mounts or deletes the data. A local Volume's
// data never moves: a silo whose Volume is on a host that is gone waits for it.
type LocalPlacement struct {
	Client  *client.Client
	Silos   *informer.Informer
	Claims  *informer.Informer
	Volumes *informer.Informer
}

// Name implements engine.Controller.
func (c *LocalPlacement) Name() string { return "local-volumes" }

// Kind implements engine.Controller.
func (c *LocalPlacement) Kind() string { return "Silo" }

// Reconcile implements engine.Controller.
func (c *LocalPlacement) Reconcile(ctx context.Context, k engine.Key) (engine.Result, error) {
	o, ok := c.Silos.Get(k.Namespace, k.Name)
	if !ok {
		return engine.Result{}, nil
	}
	s := o.(*v1.Silo)
	if s.DeletionTimestamp != nil || s.Status.Host == "" {
		return engine.Result{}, nil
	}
	for _, v := range s.Spec.Volumes {
		if v.Class != v1.VolumeLocal || v.Claim == "" {
			continue
		}
		co, ok := c.Claims.Get(s.Namespace, v.Claim)
		if !ok {
			continue
		}
		cl := co.(*v1.VolumeClaim)
		if cl.Status.Phase != v1.ClaimBound || cl.Status.Volume == "" {
			continue // the claim, once bound, looks again (Map)
		}
		vo, ok := c.Volumes.Get("", cl.Status.Volume)
		if !ok {
			continue
		}
		vol := vo.(*v1.StorageVolume)
		if vol.DeletionTimestamp != nil || !holds(vol, cl) || vol.Spec.Class != v1.VolumeLocal {
			continue
		}
		host := s.Status.Host
		if err := SetVolumeStatus(ctx, c.Client, vol.Name, func(st *v1.StorageVolumeStatus) {
			if st.Host == "" { // only ever set once: its latest copy decides
				st.Host = host
				st.Message = "its data is on " + host + " (where silo " + s.Namespace + "/" + s.Name + " was placed first): every silo using it runs there"
			}
		}); err != nil {
			return engine.Result{}, err
		}
	}
	return engine.Result{}, nil
}

// Map implements engine.Mapper: a claim bound, or its Volume changing, looks at the silos of its
// namespace naming it.
func (c *LocalPlacement) Map(changed engine.Key) []engine.Key {
	var ns, claim string
	switch changed.Kind {
	case "VolumeClaim":
		ns, claim = changed.Namespace, changed.Name
	case "Volume":
		o, ok := c.Volumes.Get("", changed.Name)
		if !ok {
			return nil
		}
		r := o.(*v1.StorageVolume).Spec.ClaimRef
		if r == nil {
			return nil
		}
		ns, claim = r.Namespace, r.Name
	default:
		return nil
	}
	var out []engine.Key
	for _, o := range c.Silos.List() {
		s := o.(*v1.Silo)
		if s.Namespace == ns && slices.ContainsFunc(s.Spec.Volumes, func(v v1.Volume) bool { return v.Claim == claim }) {
			out = append(out, engine.Key{Kind: "Silo", Namespace: s.Namespace, Name: s.Name})
		}
	}
	return out
}

// deleteLocal lets a local Volume being deleted go once its data is: made nowhere yet, no longer
// listed by its host (whose agent deletes it, deleteVolumes), or on a host that was removed
// (kvoadm host remove, kvo delete host --confirm-off): its data is assumed gone with the host, and
// were the machine to come back, its agent wipes the data of a Volume that is gone
// (wipeGoneVolumes). A host that is only unreachable is still a Host: the delete waits for it.
func (c *VolumeData) deleteLocal(ctx context.Context, vol *v1.StorageVolume, poll time.Duration) (engine.Result, error) {
	host := vol.Status.Host
	if host == "" { // no silo ever used it: no data made
		return engine.Result{}, updateFinalizers(ctx, c.Client, vol, FinalizerVolumeData, "")
	}
	var h v1.Host
	err := c.Client.Get(ctx, "Host", "", host, &h)
	switch {
	case client.IsNotFound(err): // removed: its data is assumed gone with it
		return engine.Result{}, updateFinalizers(ctx, c.Client, vol, FinalizerVolumeData, "")
	case err != nil:
		return engine.Result{}, err
	}
	var g *v1.RestoreGate
	var gate v1.RestoreGate
	if err := c.Client.Get(ctx, "RestoreGate", "", v1.RestoreGateName, &gate); err == nil {
		g = &gate
	} else if !client.IsNotFound(err) {
		return engine.Result{}, err
	}
	if reported, holds := holdsLocal(&h, g, vol.Name); reported && !holds {
		return engine.Result{}, updateFinalizers(ctx, c.Client, vol, FinalizerVolumeData, "")
	}
	return engine.Result{RequeueAfter: poll}, SetVolumeStatus(ctx, c.Client, vol.Name, func(st *v1.StorageVolumeStatus) {
		st.Phase, st.Message = v1.VolumeDeleting, "deleting its data on "+host+" (its agent does, once no silo there uses it)"
	})
}

// holdsLocal says whether host h has listed its local Volumes, in the restored history g if there
// is one (a restored store's Host still has the backup's list), and whether name is among them.
func holdsLocal(h *v1.Host, g *v1.RestoreGate, name string) (reported, holds bool) {
	r := h.Status.LocalVolumes
	if r == nil || (g != nil && g.Spec.History != "" && r.History != g.Spec.History) {
		return false, false
	}
	return true, slices.Contains(r.Held, name)
}

// verifyLocal is verify for a local Volume: its host's list in the restored history says. Listed,
// it is what it was; not listed, Lost; not said yet (or its host gone), Unverified.
func (c *VolumeData) verifyLocal(ctx context.Context, vol *v1.StorageVolume, g *v1.RestoreGate, poll time.Duration) (engine.Result, error) {
	set := func(phase, msg, verified string) error {
		return SetVolumeStatus(ctx, c.Client, vol.Name, func(st *v1.StorageVolumeStatus) { st.Phase, st.Message, st.Verified = phase, msg, verified })
	}
	host := vol.Status.Host
	var h v1.Host
	err := c.Client.Get(ctx, "Host", "", host, &h)
	switch {
	case client.IsNotFound(err):
		return engine.Result{RequeueAfter: time.Minute}, set(v1.VolumeUnverified, "restored: its data is on "+host+", which isn't a host now: not bound until "+host+" joins again and lists it", "")
	case err != nil:
		return engine.Result{}, err
	}
	reported, holds := holdsLocal(&h, g, vol.Name)
	switch {
	case !reported:
		return engine.Result{RequeueAfter: poll}, set(v1.VolumeUnverified, "restored: waiting for "+host+" to list the local Volumes it holds in this history", "")
	case !holds:
		return engine.Result{}, set(v1.VolumeLost, "restored, and "+host+", where its data was, doesn't hold it (history "+g.Spec.History+")", g.Spec.History)
	}
	phase := v1.VolumeReleased
	if vol.Spec.ClaimRef != nil {
		phase = v1.VolumeBound
	}
	return engine.Result{}, set(phase, "restored; "+host+" holds its data", g.Spec.History)
}

var (
	_ engine.Controller = (*LocalPlacement)(nil)
	_ engine.Mapper     = (*LocalPlacement)(nil)
)
