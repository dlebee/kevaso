package plugins

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/drivertest"
	"kevaso.com/core/sdk/ksi"
)

// K-038 at use: a provider registered from its socket may answer AttachVolume only with a device
// under a prefix its Provider declares (spec.devicePrefixes); with none declared, every device
// answer is refused and the error says what to do. A clean path elsewhere (the host's own disk) is
// refused too.
func TestDevicesOutsideTheProvidersPrefixesAreRefused(t *testing.T) {
	dir, _ := os.MkdirTemp("", "kpd")
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	var prefixes []string
	r := &Registry{Dir: filepath.Join(dir, "run"), DevicePrefixes: func(string) ([]string, bool) { return prefixes, true }}
	d := &devicePlugin{Conn: Local("fake", "0.0.0", drivertest.New())}
	serveSide(t, filepath.Join(dir, "run", "fake", driver.ControllerSocket), "fake", struct{ ksi.Controller }{d}) // KSI only
	r.scan(context.Background(), r.Dir)
	p, _, ok := r.Storage(drivertest.ClassBlock)
	if !ok {
		t.Fatal("never registered")
	}
	attach := func(dev string) error {
		d.device = dev
		_, err := p.Conn.AttachVolume(context.Background(), ksi.Attachment{Class: drivertest.ClassBlock, Handle: "vol-1"})
		return err
	}
	// None declared: refused, saying how to declare one.
	if err := attach("/dev/disk/by-id/fake-vol-1"); !errors.Is(err, ErrBadAnswer) || !strings.Contains(err.Error(), "devicePrefixes") {
		t.Fatalf("no prefix declared: %v", err)
	}
	prefixes = []string{"/dev/disk/by-id/fake-"}
	if err := attach("/dev/disk/by-id/fake-vol-1"); err != nil {
		t.Fatalf("its own device: %v", err)
	}
	for _, dev := range []string{"/dev/sda1", "/dev/vdb", "/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi0"} {
		if err := attach(dev); !errors.Is(err, ErrBadAnswer) || !strings.Contains(err.Error(), "provider fake: AttachVolume vol-1") {
			t.Errorf("%s passed on: %v", dev, err)
		}
	}
}
