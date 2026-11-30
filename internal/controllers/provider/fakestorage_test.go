package provider_test

import (
	"context"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/controllers/provider"
	"kevaso.com/core/internal/providers"
	"kevaso.com/core/internal/providers/providerstest"
)

// fakeStorage serves the fake plugin's storage classes to the volume controller directly, as a
// provisioner answering it would: the controller's decisions are what these tests check, not the
// Volume objects in between (internal/controllers/provider/storage_test.go checks those).
type fakeStorage struct{ f *providerstest.Fake }

func (s fakeStorage) Storage(class string) (*provider.StorageBackend, providers.Class, bool) {
	info, _ := s.f.Info(context.Background())
	for _, c := range info.Storage {
		if c.Name == class {
			return &provider.StorageBackend{Name: info.Name, Conn: fakeConn(s)}, c, true
		}
	}
	return nil, providers.Class{}, false
}

type fakeConn struct{ f *providerstest.Fake }

func (c fakeConn) EnsureVolume(ctx context.Context, _ *v1.Silo, _ string, v providers.Volume) (providers.VolumeStatus, error) {
	return c.f.EnsureVolume(ctx, v)
}

func (c fakeConn) AttachVolume(ctx context.Context, _ *v1.Silo, _ string, a providers.Attachment) (providers.AttachmentStatus, error) {
	return c.f.AttachVolume(ctx, a)
}

func (c fakeConn) DetachVolume(ctx context.Context, _ *v1.Silo, _ string, a providers.Attachment) error {
	return c.f.DetachVolume(ctx, a)
}

func (c fakeConn) DeleteVolume(ctx context.Context, _ *v1.Silo, _ string, r providers.VolumeRef) error {
	return c.f.DeleteVolume(ctx, r)
}
