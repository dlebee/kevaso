package provider

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/providers"
	"kevaso.com/core/internal/scheduler"
)

// StorageClasses says what serves a storage class: the backend the volume controller asks, and the
// class's shape (mounted or attached, its topology).
type StorageClasses interface {
	Storage(class string) (*StorageBackend, providers.Class, bool)
}

// StorageBackend serves one class's volumes. Name is its provisioner: "juicefs" (the workers'
// driver) or a provider's name (the controller serving a block class), whose machines alone take
// its volumes when the class is a block class.
type StorageBackend struct {
	Name string
	Conn VolumeBackend
}

// VolumeBackend creates, attaches, detaches and deletes a silo's volume (by its name in the silo).
// Each call is asked again until it's done: providers.ErrInProgress says it isn't yet.
type VolumeBackend interface {
	EnsureVolume(ctx context.Context, s *v1.Silo, name string, v providers.Volume) (providers.VolumeStatus, error)
	AttachVolume(ctx context.Context, s *v1.Silo, name string, a providers.Attachment) (providers.AttachmentStatus, error)
	DetachVolume(ctx context.Context, s *v1.Silo, name string, a providers.Attachment) error
	DeleteVolume(ctx context.Context, s *v1.Silo, name string, r providers.VolumeRef) error
}

// ClassSet is the StorageClass objects, as the volume controller and the scheduler need them. The
// work of each volume goes through its Volume object (ObjectVolumes).
type ClassSet struct {
	Client  *client.Client
	Classes *informer.Informer // StorageClass
	Volumes *informer.Informer // Volume (nil: always read from the API)
}

// Storage implements StorageClasses.
func (c *ClassSet) Storage(class string) (*StorageBackend, providers.Class, bool) {
	sc, ok := c.class(class)
	if !ok {
		return nil, providers.Class{}, false
	}
	return &StorageBackend{Name: sc.Provisioner(), Conn: &ObjectVolumes{Client: c.Client, Volumes: c.Volumes}}, PluginClass(sc), true
}

func (c *ClassSet) class(name string) (*v1.StorageClass, bool) {
	if c == nil || c.Classes == nil {
		return nil, false
	}
	o, ok := c.Classes.Get("", name)
	if !ok {
		return nil, false
	}
	sc, ok := o.(*v1.StorageClass)
	return sc, ok
}

// PluginClass is a StorageClass in the shape the volume controller decides with.
func PluginClass(sc *v1.StorageClass) providers.Class {
	cl := providers.Class{Name: sc.Name, Topology: sc.TopologyOf(), Reach: providers.ReachDevice}
	if sc.Mounted() {
		cl.Reach = providers.ReachMount
	} else {
		cl.OwnHostsOnly = true // a provider's block device attaches to its own machines only
	}
	return cl
}

// Scheduler is what the scheduler needs about every StorageClass, by name.
func (c *ClassSet) Scheduler() map[string]scheduler.Class {
	if c == nil || c.Classes == nil {
		return map[string]scheduler.Class{}
	}
	var list []*v1.StorageClass
	for _, o := range c.Classes.List() {
		list = append(list, o.(*v1.StorageClass))
	}
	return scheduler.StorageClasses(list)
}

// ObjectVolumes is a VolumeBackend over Volume objects: the control plane writes what it wants in
// a volume's spec and reads what its provisioner did in its status. The provisioner is never
// called: it watches its classes' Volumes.
type ObjectVolumes struct {
	Client  *client.Client
	Volumes *informer.Informer
}

// get reads the silo's volume's object fresh (the informer may be behind a status the provisioner
// just wrote). nil: none.
func (o *ObjectVolumes) get(ctx context.Context, s *v1.Silo, name string) (*v1.VolumeObject, error) {
	var vo v1.VolumeObject
	err := o.Client.Get(ctx, "Volume", s.Namespace, v1.VolumeObjectName(s.Name, name, VolumeID(s, name)), &vo)
	if client.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &vo, nil
}

// errOtherSilo: a Volume of this name belongs to an earlier silo of the same name, still being
// deleted.
var errOtherSilo = errors.New("the volume of an earlier silo of this name is still being deleted")

// answered reports whether status answers the spec as it is now.
func answered(vo *v1.VolumeObject) bool { return vo.Status.ObservedGeneration >= vo.Generation }

func failed(vo *v1.VolumeObject) error {
	if vo.Status.Phase == v1.VolumeFailed {
		return fmt.Errorf("its provisioner: %s", vo.Status.Message)
	}
	return nil
}

func inProgress(vo *v1.VolumeObject, what string) error {
	m := what
	if vo.Status.Message != "" {
		m += ": " + vo.Status.Message
	}
	return fmt.Errorf("%s: %w", m, providers.ErrInProgress)
}

// EnsureVolume implements VolumeBackend: the Volume exists, at least this big; done once its
// provisioner gave it a handle for this spec.
func (o *ObjectVolumes) EnsureVolume(ctx context.Context, s *v1.Silo, name string, v providers.Volume) (providers.VolumeStatus, error) {
	vo, err := o.get(ctx, s, name)
	if err != nil {
		return providers.VolumeStatus{}, err
	}
	if vo == nil {
		vo = &v1.VolumeObject{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Volume"},
			ObjectMeta: meta.ObjectMeta{Name: v1.VolumeObjectName(s.Name, name, VolumeID(s, name)), Namespace: s.Namespace,
				Finalizers: []string{v1.FinalizerVolume},
				Labels:     map[string]string{v1.LabelVolumeSilo: s.Name, v1.LabelVolumeName: name}},
			Spec: v1.VolumeObjectSpec{Class: v.Class, ID: v.ID, Silo: s.Name, Name: name, Label: v.Name, SizeBytes: v.SizeBytes, Region: v.Region}}
		if err := o.Client.Create(ctx, vo); err != nil && !client.IsConflict(err) {
			return providers.VolumeStatus{}, err
		}
		return providers.VolumeStatus{}, fmt.Errorf("volume %s made, waiting for its provisioner: %w", vo.Name, providers.ErrInProgress)
	}
	if vo.Spec.ID != v.ID {
		return providers.VolumeStatus{}, fmt.Errorf("%w (%s): %w", errOtherSilo, vo.Name, providers.ErrInProgress)
	}
	if vo.DeletionTimestamp != nil {
		return providers.VolumeStatus{}, fmt.Errorf("volume %s is being deleted: %w", vo.Name, providers.ErrInProgress)
	}
	if v.SizeBytes > vo.Spec.SizeBytes || (vo.Spec.Region == "" && v.Region != "") {
		if v.SizeBytes > vo.Spec.SizeBytes {
			vo.Spec.SizeBytes = v.SizeBytes
		}
		if vo.Spec.Region == "" {
			vo.Spec.Region = v.Region
		}
		if err := o.Client.Update(ctx, vo); err != nil {
			return providers.VolumeStatus{}, err
		}
		return providers.VolumeStatus{}, fmt.Errorf("volume %s changed, waiting for its provisioner: %w", vo.Name, providers.ErrInProgress)
	}
	if err := failed(vo); err != nil {
		return providers.VolumeStatus{}, err
	}
	if !answered(vo) || vo.Status.Handle == "" {
		return providers.VolumeStatus{}, inProgress(vo, "waiting for its provisioner to create it")
	}
	return providers.VolumeStatus{Handle: vo.Status.Handle, Region: vo.Status.Region, SizeBytes: vo.Status.SizeBytes, SizeEnforced: vo.Status.SizeEnforced}, nil
}

// AttachVolume implements VolumeBackend: spec.attachTo is the host; done once status says it is
// attached there, with its device.
func (o *ObjectVolumes) AttachVolume(ctx context.Context, s *v1.Silo, name string, a providers.Attachment) (providers.AttachmentStatus, error) {
	vo, err := o.get(ctx, s, name)
	if err != nil {
		return providers.AttachmentStatus{}, err
	}
	if vo == nil || vo.Status.Handle != a.Handle {
		return providers.AttachmentStatus{}, fmt.Errorf("volume %s: %w", v1.VolumeObjectName(s.Name, name, VolumeID(s, name)), providers.ErrNotFound)
	}
	if vo.Status.AttachedTo != "" && vo.Status.AttachedTo != a.Host.Name {
		return providers.AttachmentStatus{}, fmt.Errorf("volume %s is attached to %s: %w", vo.Name, vo.Status.AttachedTo, providers.ErrConflict)
	}
	if vo.Spec.AttachTo != a.Host.Name || vo.Spec.AttachToID != a.Host.ID {
		vo.Spec.AttachTo, vo.Spec.AttachToID = a.Host.Name, a.Host.ID
		if err := o.Client.Update(ctx, vo); err != nil {
			return providers.AttachmentStatus{}, err
		}
		return providers.AttachmentStatus{}, fmt.Errorf("attaching to %s: %w", a.Host.Name, providers.ErrInProgress)
	}
	if err := failed(vo); err != nil {
		return providers.AttachmentStatus{}, err
	}
	if !answered(vo) || vo.Status.AttachedTo != a.Host.Name || vo.Status.Device == "" {
		return providers.AttachmentStatus{}, inProgress(vo, "attaching to "+a.Host.Name)
	}
	return providers.AttachmentStatus{Device: vo.Status.Device}, nil
}

// DetachVolume implements VolumeBackend: no spec.attachTo; done once status says it is attached
// nowhere.
func (o *ObjectVolumes) DetachVolume(ctx context.Context, s *v1.Silo, name string, a providers.Attachment) error {
	vo, err := o.get(ctx, s, name)
	if err != nil {
		return err
	}
	if vo == nil {
		return providers.ErrNotFound
	}
	if vo.Spec.AttachTo != "" {
		vo.Spec.AttachTo, vo.Spec.AttachToID = "", ""
		if err := o.Client.Update(ctx, vo); err != nil {
			return err
		}
		return fmt.Errorf("detaching from %s: %w", a.Host.Name, providers.ErrInProgress)
	}
	if !answered(vo) || vo.Status.AttachedTo != "" {
		return inProgress(vo, "detaching from "+a.Host.Name)
	}
	return nil
}

// DeleteVolume implements VolumeBackend: the Volume is deleted; its provisioner removes what backs
// it and says so (phase Deleted), and only then does the control plane let the object go.
func (o *ObjectVolumes) DeleteVolume(ctx context.Context, s *v1.Silo, name string, r providers.VolumeRef) error {
	vo, err := o.get(ctx, s, name)
	if err != nil {
		return err
	}
	if vo == nil {
		return providers.ErrNotFound
	}
	if vo.Spec.ID != VolumeID(s, name) {
		return providers.ErrNotFound // a later silo's: this one's is gone
	}
	if vo.DeletionTimestamp == nil {
		if err := o.Client.Delete(ctx, "Volume", vo.Namespace, vo.Name); err != nil && !client.IsNotFound(err) {
			return err
		}
		return fmt.Errorf("deleting volume %s: %w", vo.Name, providers.ErrInProgress)
	}
	if vo.Status.Phase != v1.VolumeDeleted {
		return inProgress(vo, "waiting for its provisioner to delete it")
	}
	vo.Finalizers = slices.DeleteFunc(vo.Finalizers, func(f string) bool { return f == v1.FinalizerVolume })
	if err := o.Client.Update(ctx, vo); err != nil && !client.IsNotFound(err) {
		return err
	}
	return nil
}

var (
	_ StorageClasses = (*ClassSet)(nil)
	_ VolumeBackend  = (*ObjectVolumes)(nil)
)
