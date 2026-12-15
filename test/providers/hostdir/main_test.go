package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"kevaso.com/core/sdk/drivertest"
	"kevaso.com/core/sdk/ksi"
)

func TestHandlesStayUnderTheRoot(t *testing.T) {
	p := &Plugin{Root: "/srv/hostdir"}
	for _, h := range []string{"../etc", "uid/../../etc", "/abs/x", "uid", "uid/name/extra", "UID/x"} {
		if d, err := p.dir(h); err == nil {
			t.Errorf("handle %q accepted: %s", h, d)
		}
	}
	if d, err := p.dir("0f3a-uid/disk.root"); err != nil || d != "/srv/hostdir/volumes/0f3a-uid/disk.root" {
		t.Errorf("a good handle: %q %v", d, err)
	}
}

func TestEnsureAndDelete(t *testing.T) {
	root := t.TempDir()
	p := &Plugin{Root: root}
	st, err := p.EnsureVolume(context.Background(), ksi.Volume{Class: Class, ID: "u1/home", SizeBytes: 5, Parameters: sec})
	if err != nil || st.Handle != "u1/home" || st.SizeEnforced {
		t.Fatalf("ensure: %+v %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(root, "volumes/u1/home")); err != nil {
		t.Fatal(err)
	}
	if err := p.DeleteVolume(context.Background(), ksi.VolumeRef{Class: Class, Handle: "u1/home", Parameters: sec}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "volumes/u1")); !os.IsNotExist(err) {
		t.Errorf("the silo's folder is left: %v", err)
	}
}

func TestUnescape(t *testing.T) {
	if got := unescape(`/a\040b\\x`); got != `/a b\\x` {
		t.Errorf("%q", got)
	}
}

var sec = json.RawMessage(`{"token": "t0k"}`)

func TestRefusesWithoutTheToken(t *testing.T) {
	p := &Plugin{Root: t.TempDir()}
	if _, err := p.EnsureVolume(context.Background(), ksi.Volume{Class: Class, ID: "u1/home"}); err == nil {
		t.Fatal("a volume without the class's secret")
	}
}

// The test provider keeps the protocol's promises too (its node side's mounts aren't checked here:
// they bind-mount, which takes root on Linux).
func TestConformance(t *testing.T) {
	drivertest.Conformance(t, drivertest.Suite{Name: "hostdir", Controller: &Plugin{Root: t.TempDir()}, Region: "lab", Parameters: sec})
}
