package provider

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/internal/plugins"
	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/ksi"
)

// Finalizers of the volume kinds (the owner's P2).
const (
	// FinalizerClaimInUse keeps a VolumeClaim while a silo names it (in its spec, or in its
	// status while its volume is still attached or mounted somewhere): a claim in use can't go.
	FinalizerClaimInUse = "kevaso.com/claim-in-use"
	// FinalizerVolumeData keeps a Volume until its data is deleted at its provider.
	FinalizerVolumeData = "kevaso.com/volume-data"
)

// Claims binds each VolumeClaim to a Volume, and releases it when the claim is deleted (the
// owner's P2, Kubernetes' model). A claim gets a new Volume (vol-UID) on its class, its data made
// at the provider on the first silo that uses it (where that silo's host is: the volumes
// controller), or the Released Volume it names (spec.volume: re-bound only on purpose). Deleting
// the claim waits until no silo uses it, then releases its Volume: Retain keeps it, Released;
// Delete deletes it, and with it the data (Volumes).
type Claims struct {
	Client  *client.Client
	Claims  *informer.Informer
	Volumes *informer.Informer
	Silos   *informer.Informer
	Plugins *plugins.Registry
	Poll    time.Duration
}

// Name implements engine.Controller.
func (c *Claims) Name() string { return "claims" }

// Kind implements engine.Controller.
func (c *Claims) Kind() string { return "VolumeClaim" }

func (c *Claims) poll() time.Duration {
	if c.Poll > 0 {
		return c.Poll
	}
	return 5 * time.Second
}

// Reconcile implements engine.Controller.
func (c *Claims) Reconcile(ctx context.Context, k engine.Key) (engine.Result, error) {
	var cl v1.VolumeClaim
	if err := c.Client.Get(ctx, "VolumeClaim", k.Namespace, k.Name, &cl); err != nil {
		return engine.Result{}, client.IgnoreNotFound(err)
	}
	if cl.DeletionTimestamp != nil {
		return c.release(ctx, &cl)
	}
	if !hasString(cl.Finalizers, FinalizerClaimInUse) {
		return engine.Result{}, updateFinalizers(ctx, c.Client, &cl, "", FinalizerClaimInUse)
	}
	if cl.Status.Phase == v1.ClaimBound && cl.Status.Volume != "" {
		if vol := c.volume(ctx, cl.Status.Volume); vol != nil && holds(vol, &cl) && vol.Status.Phase != v1.VolumeLost {
			return engine.Result{}, c.grow(ctx, &cl, vol)
		}
	}
	name := cl.Spec.Volume
	if name == "" {
		name = v1.VolumeName(cl.UID)
	}
	vol := c.volume(ctx, name)
	switch {
	case vol == nil && cl.Spec.Volume != "":
		return c.pending(ctx, &cl, "no Volume "+name+" to take")
	case vol == nil:
		vol = &v1.StorageVolume{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Volume"},
			ObjectMeta: meta.ObjectMeta{Name: name, Finalizers: []string{FinalizerVolumeData},
				Labels: map[string]string{"kevaso.com/claim-namespace": cl.Namespace, "kevaso.com/claim": cl.Name}},
			Spec: v1.StorageVolumeSpec{Class: cl.Spec.Class, Size: cl.Spec.Size, ReclaimPolicy: c.Plugins.Reclaim(cl.Spec.Class),
				ClaimRef: &v1.ClaimRef{Namespace: cl.Namespace, Name: cl.Name, UID: cl.UID}}}
		if err := c.Client.Create(ctx, vol); err != nil && !client.IsAlreadyExists(err) {
			return engine.Result{}, err
		}
		made := "made at its provider when a silo first uses it"
		if cl.Spec.Class == v1.VolumeLocal {
			made = "made on a host's own disk when a silo first uses it, where that silo runs"
		}
		if err := c.setVolumePhase(ctx, name, v1.VolumeBound, made); err != nil {
			return engine.Result{}, err
		}
	case holds(vol, &cl) && vol.Status.Phase == v1.VolumeLost:
		return engine.Result{}, c.setClaimStatus(ctx, &cl, v1.VolumeClaimStatus{Phase: v1.ClaimLost, Volume: name, Message: vol.Status.Message})
	case holds(vol, &cl):
	case vol.Spec.ClaimRef != nil:
		return c.pending(ctx, &cl, fmt.Sprintf("Volume %s is bound to claim %s/%s", name, vol.Spec.ClaimRef.Namespace, vol.Spec.ClaimRef.Name))
	case vol.Status.Phase != v1.VolumeReleased:
		return c.pending(ctx, &cl, fmt.Sprintf("Volume %s is %s, not Released", name, vol.Status.Phase))
	case vol.Spec.Class != cl.Spec.Class:
		return c.pending(ctx, &cl, fmt.Sprintf("Volume %s is on class %s, the claim on %s", name, vol.Spec.Class, cl.Spec.Class))
	case c.unverified(ctx, vol):
		return c.pending(ctx, &cl, "Volume "+name+" was restored and its provider hasn't confirmed its data yet")
	default: // a Released Volume this claim names: taken, its data with it
		vol.Spec.ClaimRef = &v1.ClaimRef{Namespace: cl.Namespace, Name: cl.Name, UID: cl.UID}
		if err := c.Client.Update(ctx, vol); err != nil {
			return engine.Result{}, err
		}
		if err := c.setVolumePhase(ctx, name, v1.VolumeBound, "taken by claim "+cl.Namespace+"/"+cl.Name); err != nil {
			return engine.Result{}, err
		}
	}
	return engine.Result{}, c.setClaimStatus(ctx, &cl, v1.VolumeClaimStatus{Phase: v1.ClaimBound, Volume: name})
}

// grow carries a claim's size to its Volume (the API lets it only grow, and only where its class
// allows it), and says on the claim what the Volume has: its capacity, and the size a grow is under
// way to. The data is grown by VolumeData (at the provider) or by its host (a local one).
func (c *Claims) grow(ctx context.Context, cl *v1.VolumeClaim, vol *v1.StorageVolume) error {
	if cl.Spec.Size != vol.Spec.Size && bytesOf(cl.Spec.Size) > bytesOf(vol.Spec.Size) {
		was := v1.VolumeCapacity(vol)
		if err := SetVolumeStatus(ctx, c.Client, vol.Name, func(st *v1.StorageVolumeStatus) { // first: what it has now
			if st.Capacity == "" {
				st.Capacity = was
			}
		}); err != nil {
			return err
		}
		if err := c.Client.Get(ctx, "Volume", "", vol.Name, vol); err != nil {
			return client.IgnoreNotFound(err)
		}
		vol.Spec.Size = cl.Spec.Size
		if err := c.Client.Update(ctx, vol); err != nil {
			return err
		}
	}
	st := cl.Status
	st.Capacity, st.Resizing, st.ResizeNote = v1.VolumeCapacity(vol), "", ""
	if st.Capacity != vol.Spec.Size {
		st.Resizing, st.ResizeNote = vol.Spec.Size, vol.Status.ResizeNote
	}
	return c.setClaimStatus(ctx, cl, st)
}

// bytesOf is a size in bytes (0 when it doesn't read).
func bytesOf(size string) int64 {
	n, _ := v1.ParseBytes(size)
	return n
}

// release is a claim being deleted: once no silo uses it, its Volume follows its reclaimPolicy.
func (c *Claims) release(ctx context.Context, cl *v1.VolumeClaim) (engine.Result, error) {
	if !hasString(cl.Finalizers, FinalizerClaimInUse) {
		return engine.Result{}, nil
	}
	if users := ClaimUsers(c.silos(), cl.Namespace, cl.Name); len(users) > 0 {
		msg := "in use by silo " + strings.Join(users, ", ") + ": it goes once no silo uses it"
		if cl.Status.Message != msg {
			st := cl.Status
			st.Message = msg
			if err := c.setClaimStatus(ctx, cl, st); err != nil {
				return engine.Result{}, err
			}
		}
		return engine.Result{RequeueAfter: c.poll()}, nil
	}
	if cl.Status.Volume != "" {
		if vol := c.volume(ctx, cl.Status.Volume); vol != nil && holds(vol, cl) {
			if err := c.releaseVolume(ctx, vol); err != nil {
				return engine.Result{}, err
			}
		}
	}
	return engine.Result{}, updateFinalizers(ctx, c.Client, cl, FinalizerClaimInUse, "")
}

// releaseVolume lets go of vol, its claim gone: Delete deletes it (the data with it, Volumes);
// Retain keeps it, Released, for a person to take again by name or delete.
func (c *Claims) releaseVolume(ctx context.Context, vol *v1.StorageVolume) error {
	vol.Spec.ClaimRef = nil // first: a Volume a claim holds can't be deleted
	if err := c.Client.Update(ctx, vol); err != nil {
		return client.IgnoreNotFound(err)
	}
	if vol.Reclaim() == v1.ReclaimDelete {
		return client.IgnoreNotFound(c.Client.Delete(ctx, "Volume", "", vol.Name))
	}
	return c.setVolumePhase(ctx, vol.Name, v1.VolumeReleased, "its claim was deleted; its data is kept (reclaimPolicy Retain): kvo delete volume "+vol.Name+" deletes it")
}

func (c *Claims) pending(ctx context.Context, cl *v1.VolumeClaim, why string) (engine.Result, error) {
	return engine.Result{RequeueAfter: c.poll()}, c.setClaimStatus(ctx, cl, v1.VolumeClaimStatus{Phase: v1.ClaimPending, Message: why})
}

func (c *Claims) setClaimStatus(ctx context.Context, cl *v1.VolumeClaim, st v1.VolumeClaimStatus) error {
	if cl.Status == st {
		return nil
	}
	cl.Status = st
	return client.IgnoreNotFound(c.Client.UpdateStatus(ctx, cl))
}

func (c *Claims) setVolumePhase(ctx context.Context, name, phase, msg string) error {
	return SetVolumeStatus(ctx, c.Client, name, func(st *v1.StorageVolumeStatus) { st.Phase, st.Message = phase, msg })
}

// unverified is Unverified with the restored history's gate, if there is one.
func (c *Claims) unverified(ctx context.Context, vol *v1.StorageVolume) bool {
	var g v1.RestoreGate
	if err := c.Client.Get(ctx, "RestoreGate", "", v1.RestoreGateName, &g); err != nil {
		return false
	}
	return Unverified(vol, &g)
}

func (c *Claims) volume(ctx context.Context, name string) *v1.StorageVolume {
	var vol v1.StorageVolume
	if err := c.Client.Get(ctx, "Volume", "", name, &vol); err != nil {
		return nil
	}
	return &vol
}

func (c *Claims) silos() []*v1.Silo {
	if c.Silos == nil {
		return nil
	}
	var out []*v1.Silo
	for _, o := range c.Silos.List() {
		out = append(out, o.(*v1.Silo))
	}
	return out
}

// Map implements engine.Mapper: a silo that names a claim, or did (its status), looks at it
// again (a claim being deleted waits for its last user), and so does a Volume's claim.
func (c *Claims) Map(changed engine.Key) []engine.Key {
	switch changed.Kind {
	case "Silo":
		o, ok := c.Silos.Get(changed.Namespace, changed.Name)
		if !ok {
			return nil
		}
		s := o.(*v1.Silo)
		seen := map[string]bool{}
		var out []engine.Key
		for _, n := range siloClaims(s) {
			if !seen[n] {
				seen[n] = true
				out = append(out, engine.Key{Kind: "VolumeClaim", Namespace: s.Namespace, Name: n})
			}
		}
		return out
	case "Volume":
		o, ok := c.Volumes.Get("", changed.Name)
		if !ok {
			return nil
		}
		if r := o.(*v1.StorageVolume).Spec.ClaimRef; r != nil {
			return []engine.Key{{Kind: "VolumeClaim", Namespace: r.Namespace, Name: r.Name}}
		}
	}
	return nil
}

// siloClaims are the claims a silo names in its spec or still has in its status.
func siloClaims(s *v1.Silo) []string {
	var out []string
	for _, v := range s.Spec.Volumes {
		if v.Claim != "" {
			out = append(out, v.Claim)
		}
	}
	for _, v := range s.Status.Volumes {
		if v.Claim != "" {
			out = append(out, v.Claim)
		}
	}
	return out
}

// ClaimUsers are the silos of namespace ns that use claim name: in their spec (while they live),
// or in their status (a volume still attached or mounted, being let go).
func ClaimUsers(silos []*v1.Silo, ns, name string) []string {
	var out []string
	for _, s := range silos {
		if s.Namespace != ns {
			continue
		}
		for _, n := range siloClaims(s) {
			if n == name {
				out = append(out, s.Name)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// holds says vol is bound to this very claim (its UID: a claim made again under the name is
// another).
func holds(vol *v1.StorageVolume, cl *v1.VolumeClaim) bool {
	r := vol.Spec.ClaimRef
	return r != nil && r.Namespace == cl.Namespace && r.Name == cl.Name && r.UID == cl.UID
}

// VolumeData deletes a Volume's data at its provider when the Volume is deleted (kvo delete volume
// NAME, or a Delete policy's release), then lets the object go. A Volume a claim still holds is
// left alone: its claim's deletion releases it first.
type VolumeData struct {
	Client  *client.Client
	Claims  *informer.Informer
	Silos   *informer.Informer // for a filesystem grown where a Volume is mounted (expand.go); nil: none seen
	Volumes *informer.Informer // for Map: a restore's gate looks at every Volume again
	Plugins *plugins.Registry
	Poll    time.Duration
}

// Map implements engine.Mapper: a restored history (its gate) has every Volume checked; a host's
// change (its list of local Volumes) looks again at the local Volumes on it that wait for that list;
// a silo's (a filesystem grown where it is mounted) at the Volumes of its claims being grown.
func (c *VolumeData) Map(changed engine.Key) []engine.Key {
	if c.Volumes == nil {
		return nil
	}
	if changed.Kind == "Silo" {
		return c.mapSilo(changed)
	}
	if changed.Kind != "RestoreGate" && changed.Kind != "Host" {
		return nil
	}
	var out []engine.Key
	for _, o := range c.Volumes.List() {
		vol := o.(*v1.StorageVolume)
		if changed.Kind == "Host" && (vol.Spec.Class != v1.VolumeLocal || vol.Status.Host != changed.Name ||
			(vol.DeletionTimestamp == nil && vol.Status.Phase != v1.VolumeUnverified && v1.VolumeCapacity(vol) == vol.Spec.Size)) {
			continue // only the ones waiting on that host's list (heartbeats change Hosts often)
		}
		out = append(out, engine.Key{Kind: "Volume", Name: vol.Name})
	}
	return out
}

// mapSilo: the Volumes of a silo's claims whose filesystem is being grown where they are mounted.
func (c *VolumeData) mapSilo(changed engine.Key) []engine.Key {
	if c.Silos == nil {
		return nil
	}
	o, ok := c.Silos.Get(changed.Namespace, changed.Name)
	if !ok {
		return nil
	}
	s := o.(*v1.Silo)
	var out []engine.Key
	for _, vo := range c.Volumes.List() {
		vol := vo.(*v1.StorageVolume)
		r := vol.Spec.ClaimRef
		if vol.Status.NodeExpansion == "" || r == nil || r.Namespace != s.Namespace {
			continue
		}
		for _, vs := range s.Status.Volumes {
			if vs.Claim == r.Name {
				out = append(out, engine.Key{Kind: "Volume", Name: vol.Name})
				break
			}
		}
	}
	return out
}

// Unverified reports whether vol, made before the restored history g began, still has to be
// confirmed in that history, by its provider or, for a local one, its host (the owner: check
// restored volumes before binding). A Volume with no data made yet has nothing to check.
func Unverified(vol *v1.StorageVolume, g *v1.RestoreGate) bool {
	if vol == nil || g == nil || g.Spec.History == "" || vol.Status.Verified == g.Spec.History {
		return false
	}
	if made := vol.Status.Handle != "" || (vol.Spec.Class == v1.VolumeLocal && vol.Status.Host != ""); !made {
		return false
	}
	return vol.CreationTimestamp == nil || vol.CreationTimestamp.Before(g.Spec.Started)
}

// verify asks vol's provider whether its data is there, once per restored history: there, the
// Volume is what it was (Bound or Released); gone, it is Lost (its claim too); a provider that
// can't say keeps it Unverified, asked again later.
func (c *VolumeData) verify(ctx context.Context, vol *v1.StorageVolume, g *v1.RestoreGate, poll time.Duration) (engine.Result, error) {
	if vol.Spec.Class == v1.VolumeLocal {
		return c.verifyLocal(ctx, vol, g, poll)
	}
	set := func(phase, msg, verified string) error {
		return SetVolumeStatus(ctx, c.Client, vol.Name, func(st *v1.StorageVolumeStatus) { st.Phase, st.Message, st.Verified = phase, msg, verified })
	}
	p, _, ok := c.Plugins.Storage(vol.Spec.Class)
	if !ok {
		return engine.Result{RequeueAfter: 30 * time.Second}, set(v1.VolumeUnverified, "restored: checking its data needs the provider serving "+vol.Spec.Class, "")
	}
	_, err := p.Conn.GetVolume(ctx, ksi.VolumeRef{Class: vol.Spec.Class, Handle: vol.Status.Handle})
	switch {
	case errors.Is(err, driver.ErrNotFound):
		return engine.Result{}, set(v1.VolumeLost, "restored, and its provider says its data is gone (history "+g.Spec.History+")", g.Spec.History)
	case errors.Is(err, driver.ErrUnsupported):
		return engine.Result{RequeueAfter: time.Minute}, set(v1.VolumeUnverified, "restored: its provider can't say whether its data is there (no GetVolume): not bound until it can", "")
	case err != nil:
		return engine.Result{RequeueAfter: poll}, set(v1.VolumeUnverified, "restored: checking its data: "+err.Error(), "")
	}
	phase := v1.VolumeReleased
	if vol.Spec.ClaimRef != nil {
		phase = v1.VolumeBound
	}
	return engine.Result{}, set(phase, "restored; its provider confirmed its data", g.Spec.History)
}

// Name implements engine.Controller.
func (c *VolumeData) Name() string { return "volume-data" }

// Kind implements engine.Controller.
func (c *VolumeData) Kind() string { return "Volume" }

// Reconcile implements engine.Controller.
func (c *VolumeData) Reconcile(ctx context.Context, k engine.Key) (engine.Result, error) {
	poll := c.Poll
	if poll <= 0 {
		poll = 5 * time.Second
	}
	var vol v1.StorageVolume
	if err := c.Client.Get(ctx, "Volume", "", k.Name, &vol); err != nil {
		return engine.Result{}, client.IgnoreNotFound(err)
	}
	if r := vol.Spec.ClaimRef; r != nil && vol.DeletionTimestamp == nil {
		// Its claim gone without letting go (deleted while this controller was away): released now.
		var cl v1.VolumeClaim
		err := c.Client.Get(ctx, "VolumeClaim", r.Namespace, r.Name, &cl)
		if client.IsNotFound(err) || (err == nil && cl.UID != r.UID) {
			cs := &Claims{Client: c.Client}
			return engine.Result{}, cs.releaseVolume(ctx, &vol)
		}
		if err != nil {
			return engine.Result{}, err
		}
	}
	if vol.DeletionTimestamp == nil {
		var g v1.RestoreGate
		if err := c.Client.Get(ctx, "RestoreGate", "", v1.RestoreGateName, &g); err == nil && Unverified(&vol, &g) {
			return c.verify(ctx, &vol, &g, poll)
		} else if err != nil && !client.IsNotFound(err) {
			return engine.Result{}, err
		}
		if v1.VolumeCapacity(&vol) != vol.Spec.Size && vol.Status.Phase != v1.VolumeUnverified && vol.Status.Phase != v1.VolumeLost {
			return c.expand(ctx, &vol, poll)
		}
		return engine.Result{}, nil
	}
	if !hasString(vol.Finalizers, FinalizerVolumeData) {
		return engine.Result{}, nil
	}
	if vol.Spec.Class == v1.VolumeLocal {
		return c.deleteLocal(ctx, &vol, poll)
	}
	if vol.Status.Handle != "" {
		p, _, ok := c.Plugins.Storage(vol.Spec.Class)
		if !ok {
			return engine.Result{RequeueAfter: 30 * time.Second}, SetVolumeStatus(ctx, c.Client, vol.Name, func(st *v1.StorageVolumeStatus) {
				st.Message = "deleting its data needs the provider serving " + vol.Spec.Class
			})
		}
		if err := SetVolumeStatus(ctx, c.Client, vol.Name, func(st *v1.StorageVolumeStatus) { st.Phase, st.Message = v1.VolumeDeleting, "deleting its data" }); err != nil {
			return engine.Result{}, err
		}
		err := p.Conn.DeleteVolume(ctx, ksi.VolumeRef{Class: vol.Spec.Class, Handle: vol.Status.Handle})
		if errors.Is(err, driver.ErrInProgress) {
			return engine.Result{RequeueAfter: poll}, nil
		}
		if err != nil && !errors.Is(err, driver.ErrNotFound) {
			return engine.Result{}, err
		}
	}
	return engine.Result{}, updateFinalizers(ctx, c.Client, &vol, FinalizerVolumeData, "")
}

// SetVolumeStatus changes a Volume's status on its latest copy.
func SetVolumeStatus(ctx context.Context, c *client.Client, name string, mutate func(*v1.StorageVolumeStatus)) error {
	for range 5 {
		var cur v1.StorageVolume
		if err := c.Get(ctx, "Volume", "", name, &cur); err != nil {
			return client.IgnoreNotFound(err)
		}
		before := cur.Status
		mutate(&cur.Status)
		if cur.Status == before {
			return nil
		}
		err := c.UpdateStatus(ctx, &cur)
		if !client.IsConflict(err) {
			return client.IgnoreNotFound(err)
		}
	}
	return errors.New("the Volume kept changing; will retry")
}

// updateFinalizers removes one finalizer and/or adds one on the latest copy of obj.
func updateFinalizers(ctx context.Context, c *client.Client, obj meta.Object, remove, add string) error {
	m := obj.GetObjectMeta()
	kind := obj.GetTypeMeta().Kind
	for range 5 {
		cur, _ := v1.Clone(obj)
		if err := c.Get(ctx, kind, m.Namespace, m.Name, cur); err != nil {
			return client.IgnoreNotFound(err)
		}
		cm := cur.GetObjectMeta()
		if cm.UID != m.UID {
			return nil
		}
		var fs []string
		has := false
		for _, f := range cm.Finalizers {
			if f == remove {
				continue
			}
			has = has || f == add
			fs = append(fs, f)
		}
		if add != "" && !has {
			if cm.DeletionTimestamp != nil {
				return nil
			}
			fs = append(fs, add)
		}
		if len(fs) == len(cm.Finalizers) && (add == "" || has) {
			return nil
		}
		cm.Finalizers = fs
		err := c.Update(ctx, cur)
		if client.IsConflict(err) {
			continue
		}
		return client.IgnoreNotFound(err)
	}
	return errors.New("kept changing; will retry")
}

func hasString(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
