package agent

import (
	"context"
	"testing"

	"kevaso.com/core/internal/providers/providerstest"
)

// A device under /dev/disk/by-id/ is not enough to mount: the host's own disks are named
// there too. Only a device under the block class's devicePrefix is formatted or mounted.
func TestMountRefusesAHostDiskNamedUnderByID(t *testing.T) {
	drivers := testDrivers{prefixes: map[string]string{providerstest.ClassBlock: "/dev/disk/by-id/fake-"}}
	const dirPath = "/var/lib/kevaso/volumes/u/data"
	hostDisk := "/dev/disk/by-id/nvme-eui.0123456789abcdef"
	h := &fakeHost{codes: map[string]int{"mountpoint": 1, "blkid": 2}}
	a := &Agent{Host: h, Drivers: drivers}
	if err := a.mount(context.Background(), providerstest.ClassBlock, hostDisk, dirPath); err == nil || err == errNoDevice {
		t.Fatalf("host disk: %v", err)
	}
	for _, cmd := range []string{"test", "blkid", "mkfs", "mount "} {
		if h.did(cmd) {
			t.Errorf("host disk ran %s: %v", cmd, h.ran)
		}
	}

	own := "/dev/disk/by-id/fake-vol-1"
	h = &fakeHost{codes: map[string]int{"mountpoint": 1, "blkid": 2}}
	a.Host = h
	if err := a.mount(context.Background(), providerstest.ClassBlock, own, dirPath); err != nil {
		t.Fatalf("the plugin's device: %v", err)
	}
	if !h.did("mkfs") {
		t.Fatalf("the plugin's device was not formatted: %v", h.ran)
	}
}
