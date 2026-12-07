package cloudhypervisor

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A host-local disk did not travel, so a guest host key the silo reports is not adopted for it,
// even when its state still says its key came from a disk. That state is real: a silo created
// onto a travelling disk whose reset onto a host-local disk is cut keeps KeyFromDisk from before
// while its RootDir is already empty. The key stays and the seed is not rebuilt.
func TestAHostLocalDiskKeepsItsKeyWhenItsResetIsCut(t *testing.T) {
	ctx := context.Background()
	pub := testPub(t)
	dir := "/var/lib/kevaso/volumes/uid-web/disk.root"
	h := newFakeHost()
	if err := h.WriteFile(dir+"/"+RootImage, []byte("disk-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := newRuntime(t, h)
	sp := spec("web")
	sp.DiskHostPath = dir
	sp.GuestHostKey = pub
	if err := r.Create(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if st, ok := r.state(sp.ID); !ok || st.HostKey != pub || !st.KeyFromDisk {
		t.Fatalf("create pinned %q (from disk %v), want the reported key from the disk", st.HostKey, st.KeyFromDisk)
	}
	// The reset moves its root onto a host-local disk and is cut in its convert.
	h.answer = func(cmd string) (string, error) {
		switch {
		case strings.HasPrefix(cmd, "systemctl is-active"):
			return "inactive", errors.New("exit 3")
		case strings.HasPrefix(cmd, "systemctl show"):
			return "MainPID=0\n", nil
		case strings.HasPrefix(cmd, "qemu-img convert"):
			return "", errors.New("signal: killed")
		case strings.HasPrefix(cmd, "lvs ") || strings.HasPrefix(cmd, "lvremove") || strings.HasPrefix(cmd, "lvcreate"):
			b, err := h.lv(strings.Fields(cmd)[0], strings.Fields(cmd)[1:])
			return string(b), err
		}
		return "", nil
	}
	local := spec("web")
	if err := r.Reset(ctx, local); err == nil {
		t.Fatal("a reset whose convert was killed reported success")
	}
	st, ok := r.state(sp.ID)
	if !ok || st.RootDir != "" || !st.KeyFromDisk || st.Remake == nil {
		t.Fatalf("after the cut reset: root dir %q, from disk %v, mark %v", st.RootDir, st.KeyFromDisk, st.Remake)
	}
	n := NamesFor(sp.ID)
	seed := string(h.files[n.Dir+"/meta-data"])
	before := len(h.commands())
	if err := r.SetGuestHostKey(ctx, sp.ID, testPub(t)); err != nil {
		t.Fatal(err)
	}
	after, _ := r.state(sp.ID)
	if after.HostKey != pub {
		t.Fatalf("a host-local disk's key changed from %q to %q", pub, after.HostKey)
	}
	if got := string(h.files[n.Dir+"/meta-data"]); got != seed {
		t.Fatalf("a host-local disk's seed was rebuilt:\n%s", got)
	}
	for _, c := range h.commands()[before:] {
		if strings.Contains(c, "cloud-localds") {
			t.Fatalf("a host-local disk's seed was rebuilt: %s", c)
		}
	}
}
