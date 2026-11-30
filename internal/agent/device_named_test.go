package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"kevaso.com/core/internal/plugins"
	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/drivertest"
	"kevaso.com/core/sdk/provider"
)

// A device under /dev/disk/by-id/ is not enough to mount: the host's own disks are named
// there too. When this host has the volume's provider, only a device under its Provider's
// spec.devicePrefixes is formatted or mounted.
func TestMountRefusesAHostDiskNamedUnderByID(t *testing.T) {
	dir, err := os.MkdirTemp("", "kvol")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "run", "fake", driver.ControllerSocket)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveErr <- driver.Serve(ctx, sock, provider.Side(drivertest.Name, drivertest.Version, drivertest.New()))
	}()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		select {
		case err := <-serveErr:
			t.Fatalf("plugin socket: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("plugin socket never appeared at %s", sock)
		}
		time.Sleep(10 * time.Millisecond)
	}
	reg := &plugins.Registry{Dir: filepath.Join(dir, "run"), Every: time.Hour,
		DevicePrefixes: func(string) ([]string, bool) { return []string{"/dev/disk/by-id/fake-"}, true }}
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	go func() {
		reg.Run(runCtx)
	}()
	deadline = time.Now().Add(2 * time.Second)
	for {
		if _, _, ok := reg.Storage(drivertest.ClassBlock); ok || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, _, ok := reg.Storage(drivertest.ClassBlock); !ok {
		t.Fatal("plugin never registered")
	}

	const dirPath = "/var/lib/kevaso/volumes/u/data"
	hostDisk := "/dev/disk/by-id/nvme-eui.0123456789abcdef"
	h := &fakeHost{codes: map[string]int{"mountpoint": 1, "blkid": 2}}
	a := &Agent{Host: h, Nodes: reg}
	if err := a.mount(context.Background(), drivertest.ClassBlock, hostDisk, dirPath); err == nil || err == errNoDevice {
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
	if err := a.mount(context.Background(), drivertest.ClassBlock, own, dirPath); err != nil {
		t.Fatalf("the plugin's device: %v", err)
	}
	if !h.did("mkfs") {
		t.Fatalf("the plugin's device was not formatted: %v", h.ran)
	}
}
