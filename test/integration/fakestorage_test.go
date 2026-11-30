package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/providers"
	"kevaso.com/core/internal/providers/providerstest"
)

// mountDrivers is a worker's storage drivers in a test: one node mounting the named classes.
type mountDrivers map[string]providers.Node

func (d mountDrivers) Mounter(class string) (providers.Node, bool) {
	n, ok := d[class]
	return n, ok
}

func (mountDrivers) DevicePrefixes(string) ([]string, bool, error) { return nil, false, nil }

// blockClass is a block StorageClass served by provisioner, its devices under /dev/disk/by-id/PREFIX.
func blockClass(name, provisioner, prefix string) *v1.StorageClass {
	return &v1.StorageClass{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "StorageClass"}, ObjectMeta: meta.ObjectMeta{Name: name},
		Spec: v1.StorageClassSpec{Driver: v1.StorageDriverBlock, Block: &v1.BlockClass{Provisioner: provisioner, DevicePrefix: "/dev/disk/by-id/" + prefix}}}
}

// juicefsClass is a JuiceFS StorageClass named name (nothing in a test mounts a real one: the
// agents' drivers are fakes).
func juicefsClass(name string) *v1.StorageClass {
	return &v1.StorageClass{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "StorageClass"}, ObjectMeta: meta.ObjectMeta{Name: name},
		Spec: v1.StorageClassSpec{Driver: v1.StorageDriverJuiceFS, JuiceFS: &v1.JuiceFSClass{MetadataURL: "redis://10.0.0.9:6379/1", Bucket: "https://s3.example.test/b",
			SecretRef: v1.ClassSecretRef{Name: name + "-keys"}}}}
}

// provisionWith answers the cluster's Volume objects with a fake plugin's volumes, as a class's
// provisioner does (the workers' JuiceFS driver, a provider's controller): until ctx ends.
func provisionWith(t *testing.T, ctx context.Context, c *client.Client, f *providerstest.Fake) {
	t.Helper()
	go func() {
		for ctx.Err() == nil {
			l, err := c.List(ctx, "Volume", "")
			if err == nil {
				for _, raw := range l.Items {
					obj, _, err := v1.Decode(raw)
					if err != nil {
						continue
					}
					answerVolume(ctx, c, f, obj.(*v1.VolumeObject))
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
}

func answerVolume(ctx context.Context, c *client.Client, f *providerstest.Fake, vo *v1.VolumeObject) {
	next := vo.Status
	switch {
	case vo.DeletionTimestamp != nil:
		if vo.Status.Phase == v1.VolumeDeleted {
			return
		}
		err := f.DeleteVolume(ctx, providers.VolumeRef{Class: vo.Spec.Class, Handle: vo.Status.Handle})
		if err != nil && !errors.Is(err, providers.ErrNotFound) {
			return
		}
		next.Phase = v1.VolumeDeleted
	case vo.Status.ObservedGeneration >= vo.Generation:
		return
	default:
		st, err := f.EnsureVolume(ctx, providers.Volume{Class: vo.Spec.Class, ID: vo.Spec.ID, Name: vo.Spec.Label, SizeBytes: vo.Spec.SizeBytes, Region: vo.Spec.Region})
		if err != nil {
			return
		}
		next.Handle, next.Region, next.SizeBytes, next.SizeEnforced, next.Phase = st.Handle, st.Region, vo.Spec.SizeBytes, st.SizeEnforced, v1.VolumeReady
		// A block class's attachment follows spec.attachTo: detached from the old host first.
		if next.AttachedTo != "" && next.AttachedTo != vo.Spec.AttachTo {
			err := f.DetachVolume(ctx, providers.Attachment{Class: vo.Spec.Class, Handle: st.Handle, Host: providers.HostInfo{Name: next.AttachedTo}})
			if err != nil && !errors.Is(err, providers.ErrNotFound) {
				next.Phase, next.Message = v1.VolumeDetaching, err.Error()
				break // asked again next time; status doesn't answer this spec yet
			}
			next.AttachedTo, next.Device = "", ""
		}
		if vo.Spec.AttachTo != "" && next.AttachedTo == "" {
			hi := providers.HostInfo{Name: vo.Spec.AttachTo, ID: vo.Spec.AttachToID}
			var h v1.Host // a controller reads the host for what else it needs (its region)
			if c.Get(ctx, "Host", "", vo.Spec.AttachTo, &h) == nil && h.Status.Provider != nil {
				hi.Region = h.Status.Provider.Region
			}
			at, err := f.AttachVolume(ctx, providers.Attachment{Class: vo.Spec.Class, Handle: st.Handle, Host: hi})
			if err != nil {
				next.Phase, next.Message = v1.VolumeAttaching, err.Error()
				break
			}
			next.AttachedTo, next.Device = vo.Spec.AttachTo, at.Device
		}
		next.Message, next.ObservedGeneration = "", vo.Generation
	}
	vo.Status = next
	_ = c.UpdateStatus(ctx, vo)
}
