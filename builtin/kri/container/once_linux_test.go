//go:build linux

package container

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The real watch: a file is not gone until something reads it, and gone right after.
func TestWatchFirstReadOnLinux(t *testing.T) {
	p := filepath.Join(t.TempDir(), "value")
	if err := os.WriteFile(p, []byte("seed"), 0o444); err != nil {
		t.Fatal(err)
	}
	gone := make(chan struct{})
	if err := watchFirstRead(p, func() { _ = os.Remove(p); close(gone) }); err != nil {
		t.Fatal(err)
	}
	if err := watchFirstRead(p, func() { t.Error("watched twice") }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil { // a stat is not a read
		t.Fatal(err)
	}
	select {
	case <-gone:
		t.Fatal("removed before any read")
	case <-time.After(200 * time.Millisecond):
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "seed" {
		t.Fatalf("the first read: %q %v", b, err)
	}
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Fatal("not removed after its first read")
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("still there: %v", err)
	}
}
