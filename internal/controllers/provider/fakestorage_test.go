package provider_test

import (
	"context"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/controllers/provider"
	"kevaso.com/core/sdk/kplugin"
	"kevaso.com/core/sdk/kplugin/kplugintest"
)

// fakeStorage serves the fake plugin's storage classes to the volume controller directly, as a
// provisioner answering it would: the controller's decisions are what these tests check, not the
// Volume objects in between (internal/controllers/provider/storage_test.go checks those).
type fakeStorage struct{ f *kplugintest.Fake }

func (s fakeStorage) Storage(class string) (*provider.StorageBackend, kplugin.Class, bool) {
	info, _ := s.f.Info(context.Background())
	for _, c := range info.Storage {
		if c.Name == class {
			return &provider.StorageBackend{Name: info.Name, Conn: fakeConn(s)}, c, true
		}
	}
	return nil, kplugin.Class{}, false
}

type fakeConn struct{ f *kplugintest.Fake }

func (c fakeConn) EnsureVolume(ctx context.Context, _ *v1.Silo, _ string, v kplugin.Volume) (kplugin.VolumeStatus, error) {
	return c.f.EnsureVolume(ctx, v)
}

func (c fakeConn) AttachVolume(ctx context.Context, _ *v1.Silo, _ string, a kplugin.Attachment) (kplugin.AttachmentStatus, error) {
	return c.f.AttachVolume(ctx, a)
}

func (c fakeConn) DetachVolume(ctx context.Context, _ *v1.Silo, _ string, a kplugin.Attachment) error {
	return c.f.DetachVolume(ctx, a)
}

func (c fakeConn) DeleteVolume(ctx context.Context, _ *v1.Silo, _ string, r kplugin.VolumeRef) error {
	return c.f.DeleteVolume(ctx, r)
}
