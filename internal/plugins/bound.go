package plugins

import (
	"context"
	"encoding/json"
	"fmt"

	"kevaso.com/core/sdk/ksi"
)

// bound is a provider's connection seen through one StorageClass: every KSI call names the
// StorageClass's driver (not the class a silo names), with its parameters, each secretRef in them
// replaced by the key it names, read from kevaso-system at each call so a rotated secret reaches
// the next call. Core keeps the silo's class in its records; only the driver sees its own name.
type bound struct {
	Conn
	d      Driver
	secret func(ctx context.Context, name string) (map[string][]byte, error)
}

func (r *Registry) bind(c Conn, d Driver) Conn {
	if r.StorageClasses == nil { // tests: the class is the driver's own name, nothing to add
		return c
	}
	return &bound{Conn: c, d: d, secret: r.Secret}
}

// params is the class's parameters as its driver gets them.
func (b *bound) params(ctx context.Context) (json.RawMessage, error) {
	p, err := b.d.Parameters.Resolve(func(name string) (map[string][]byte, error) {
		if b.secret == nil {
			return nil, fmt.Errorf("this host can't read it")
		}
		return b.secret(ctx, name)
	})
	if err != nil {
		return nil, fmt.Errorf("storage driver %s: its StorageClass's %w", b.d.Driver, err)
	}
	return p, nil
}

// EnsureVolume implements ksi.Controller.
func (b *bound) EnsureVolume(ctx context.Context, v ksi.Volume) (ksi.VolumeStatus, error) {
	p, err := b.params(ctx)
	if err != nil {
		return ksi.VolumeStatus{}, err
	}
	v.Class, v.Parameters = b.d.Driver, p
	return b.Conn.EnsureVolume(ctx, v)
}

// AttachVolume implements ksi.Controller.
func (b *bound) AttachVolume(ctx context.Context, a ksi.Attachment) (ksi.AttachmentStatus, error) {
	p, err := b.params(ctx)
	if err != nil {
		return ksi.AttachmentStatus{}, err
	}
	a.Class, a.Parameters = b.d.Driver, p
	return b.Conn.AttachVolume(ctx, a)
}

// DetachVolume implements ksi.Controller.
func (b *bound) DetachVolume(ctx context.Context, a ksi.Attachment) error {
	p, err := b.params(ctx)
	if err != nil {
		return err
	}
	a.Class, a.Parameters = b.d.Driver, p
	return b.Conn.DetachVolume(ctx, a)
}

// GetVolume implements ksi.Controller.
func (b *bound) GetVolume(ctx context.Context, ref ksi.VolumeRef) (ksi.VolumeStatus, error) {
	p, err := b.params(ctx)
	if err != nil {
		return ksi.VolumeStatus{}, err
	}
	ref.Class, ref.Parameters = b.d.Driver, p
	return b.Conn.GetVolume(ctx, ref)
}

// ExpandVolume implements ksi.Controller.
func (b *bound) ExpandVolume(ctx context.Context, ref ksi.VolumeRef, sizeBytes int64) (ksi.ExpandStatus, error) {
	p, err := b.params(ctx)
	if err != nil {
		return ksi.ExpandStatus{}, err
	}
	ref.Class, ref.Parameters = b.d.Driver, p
	return b.Conn.ExpandVolume(ctx, ref, sizeBytes)
}

// DeleteVolume implements ksi.Controller.
func (b *bound) DeleteVolume(ctx context.Context, ref ksi.VolumeRef) error {
	p, err := b.params(ctx)
	if err != nil {
		return err
	}
	ref.Class, ref.Parameters = b.d.Driver, p
	return b.Conn.DeleteVolume(ctx, ref)
}

// MountVolume implements ksi.Node.
func (b *bound) MountVolume(ctx context.Context, m ksi.NodeMount) error {
	p, err := b.params(ctx)
	if err != nil {
		return err
	}
	m.Class, m.Parameters = b.d.Driver, p
	return b.Conn.MountVolume(ctx, m)
}

// UnmountVolume implements ksi.Node.
func (b *bound) UnmountVolume(ctx context.Context, m ksi.NodeMount) error {
	p, err := b.params(ctx)
	if err != nil {
		return err
	}
	m.Class, m.Parameters = b.d.Driver, p
	return b.Conn.UnmountVolume(ctx, m)
}
