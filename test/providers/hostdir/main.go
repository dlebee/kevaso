// Command hostdir is a test provider for the end-to-end tests: one storage driver, hostdir, of
// reach mount and topology global, whose volumes are folders under a root folder on the host
// (shared between hosts by whatever the test sets up, e.g. NFS). It stands in for a network file
// system (JuiceFS) where the tests need a real mount class without one. kevasod runs it from its
// Provider (provider.yaml):
//
//	hostdir controller --socket /run/kevaso-providers/hostdir/controller.sock --config FILE
//	hostdir node       --socket /run/kevaso-providers/hostdir/node.sock       --config FILE
//
// The config's root is the shared folder. The controller side makes and deletes
// ROOT/volumes/UID/NAME; the node side bind-mounts that folder where kevasod asks. Every call needs
// the StorageClass's parameter token, a secretRef that stands in for a storage key: the tests check
// it never reaches a silo. Not for production.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/ksi"
	"kevaso.com/core/sdk/provider"
)

// Class is the one storage driver.
const Class = "hostdir"

// Version is the test provider's version.
const Version = "0.0.0-test"

func main() {
	provider.Main("hostdir", Version, provider.Sides{
		Controller: func(_ context.Context, c provider.Config) (any, error) { return open(c) },
		Node: func(_ context.Context, c provider.Config) (any, error) {
			p, err := open(c)
			if err != nil {
				return nil, err
			}
			return &Node{p}, nil
		},
	})
}

func open(c provider.Config) (*Plugin, error) {
	if !filepath.IsAbs(c["root"]) {
		return nil, fmt.Errorf("config root %q: want an absolute folder", c["root"])
	}
	return &Plugin{Root: c["root"]}, nil
}

// Plugin is the controller side.
type Plugin struct{ Root string }

func (p *Plugin) classes() []ksi.Class {
	return []ksi.Class{{Name: Class, Description: "a folder on a shared root (tests only)",
		Topology: ksi.TopologyGlobal, Reach: ksi.ReachMount}}
}

// StorageClasses implements ksi.Controller.
func (p *Plugin) StorageClasses(context.Context) ([]ksi.Class, error) { return p.classes(), nil }

// token checks the class's secret is there (it stands in for a storage key).
func token(params json.RawMessage) error {
	var p struct {
		Token string `json:"token"`
	}
	if err := ksi.Params(params, &p); err != nil {
		return err
	}
	if len(strings.TrimSpace(p.Token)) == 0 {
		return errors.New("the StorageClass has no parameter token ({secretRef: {name, key}})")
	}
	return nil
}

// handle is a volume's ID as a relative folder: UID/NAME, nothing that could leave the root.
var handle = regexp.MustCompile(`^[a-z0-9-]+/[a-z0-9.-]+$`)

func (p *Plugin) dir(h string) (string, error) {
	if !handle.MatchString(h) || strings.Contains(h, "..") {
		return "", fmt.Errorf("handle %q", h)
	}
	return filepath.Join(p.Root, "volumes", h), nil
}

// EnsureVolume implements ksi.Controller: the volume's folder, made once.
func (p *Plugin) EnsureVolume(_ context.Context, v ksi.Volume) (ksi.VolumeStatus, error) {
	if err := token(v.Parameters); err != nil {
		return ksi.VolumeStatus{}, err
	}
	d, err := p.dir(v.ID)
	if err != nil {
		return ksi.VolumeStatus{}, err
	}
	if err := os.MkdirAll(d, 0o755); err != nil {
		return ksi.VolumeStatus{}, err
	}
	// The unit's umask (0077) would leave it root's alone: a volume's root is open like a disk's.
	if err := os.Chmod(d, 0o755); err != nil {
		return ksi.VolumeStatus{}, err
	}
	log.Printf("volume %s at %s", v.ID, d)
	return ksi.VolumeStatus{Handle: v.ID, SizeBytes: v.SizeBytes}, nil
}

// AttachVolume implements ksi.Controller (never called for a mount class).
func (p *Plugin) AttachVolume(context.Context, ksi.Attachment) (ksi.AttachmentStatus, error) {
	return ksi.AttachmentStatus{}, driver.ErrUnsupported
}

// DetachVolume implements ksi.Controller (never called for a mount class).
func (p *Plugin) DetachVolume(context.Context, ksi.Attachment) error {
	return driver.ErrUnsupported
}

// GetVolume implements ksi.Controller: the volume's folder, if it is there.
func (p *Plugin) GetVolume(_ context.Context, ref ksi.VolumeRef) (ksi.VolumeStatus, error) {
	if err := token(ref.Parameters); err != nil {
		return ksi.VolumeStatus{}, err
	}
	d, err := p.dir(ref.Handle)
	if err != nil {
		return ksi.VolumeStatus{}, err
	}
	if _, err := os.Lstat(d); os.IsNotExist(err) {
		return ksi.VolumeStatus{}, driver.ErrNotFound
	}
	return ksi.VolumeStatus{Handle: ref.Handle}, nil
}

// ExpandVolume implements ksi.Controller: a folder has no size of its own, so there is nothing to
// grow (size 0: core records the size asked), once the folder is there.
func (p *Plugin) ExpandVolume(_ context.Context, ref ksi.VolumeRef, sizeBytes int64) (ksi.ExpandStatus, error) {
	if err := token(ref.Parameters); err != nil {
		return ksi.ExpandStatus{}, err
	}
	d, err := p.dir(ref.Handle)
	if err != nil {
		return ksi.ExpandStatus{}, err
	}
	if _, err := os.Lstat(d); os.IsNotExist(err) {
		return ksi.ExpandStatus{}, driver.ErrNotFound
	}
	return ksi.ExpandStatus{}, nil
}

// DeleteVolume implements ksi.Controller.
func (p *Plugin) DeleteVolume(_ context.Context, ref ksi.VolumeRef) error {
	if err := token(ref.Parameters); err != nil {
		return err
	}
	d, err := p.dir(ref.Handle)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(d); os.IsNotExist(err) {
		return driver.ErrNotFound // deleted already: done
	}
	if err := os.RemoveAll(d); err != nil {
		return err
	}
	_ = os.Remove(filepath.Dir(d)) // the silo's folder, once it holds no other volume
	log.Printf("volume %s deleted", ref.Handle)
	return nil
}

// Node is the node side: bind mounts.
type Node struct{ p *Plugin }

// MountClasses implements ksi.Node.
func (n *Node) MountClasses(context.Context) ([]ksi.Class, error) { return n.p.classes(), nil }

// MountVolume implements ksi.Node.
func (n *Node) MountVolume(_ context.Context, m ksi.NodeMount) error {
	if err := token(m.Parameters); err != nil {
		return err
	}
	src, err := n.p.dir(m.Handle)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(m.Path) {
		return fmt.Errorf("path %q", m.Path)
	}
	if mounted(m.Path) {
		return nil
	}
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("volume %s: %w", m.Handle, err)
	}
	if err := os.MkdirAll(m.Path, 0o755); err != nil {
		return err
	}
	if err := bind(src, m.Path); err != nil {
		return fmt.Errorf("bind %s at %s: %w", src, m.Path, err)
	}
	log.Printf("mounted %s at %s", m.Handle, m.Path)
	return nil
}

// UnmountVolume implements ksi.Node. A folder still in use (virtiofsd, a container) is busy:
// the error says so and kevasod asks again.
func (n *Node) UnmountVolume(_ context.Context, m ksi.NodeMount) error {
	if !mounted(m.Path) {
		return nil
	}
	if err := unbind(m.Path); err != nil && !errors.Is(err, syscall.EINVAL) {
		return fmt.Errorf("unmount %s: %w", m.Path, err)
	}
	log.Printf("unmounted %s", m.Path)
	return nil
}

// mounted reports whether something is mounted at path (the host's mount table).
func mounted(path string) bool {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if fs := strings.Fields(sc.Text()); len(fs) > 4 && unescape(fs[4]) == filepath.Clean(path) {
			return true
		}
	}
	return false
}

// unescape undoes mountinfo's octal escapes (\040 for a space).
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			var c int
			if _, err := fmt.Sscanf(s[i+1:i+4], "%o", &c); err == nil {
				b.WriteByte(byte(c))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
