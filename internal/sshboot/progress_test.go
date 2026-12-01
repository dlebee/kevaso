package sshboot

import (
	"bytes"
	"io"
	"testing"
)

// The program's upload says how it goes: Progress hears it about every tenth and once at the end,
// and the host still gets every byte.
func TestInstallBinaryTellsItsProgress(t *testing.T) {
	hk := newSigner(t)
	h := startFakeHost(t, hk)
	c := connectWithPassword(t, h, hk)
	prog := bytes.Repeat([]byte("k"), 1<<20) // read in SSH-sized chunks
	var heard [][2]int64
	c.Progress = func(name string, sent, total int64) {
		if name != "kevasod" {
			t.Errorf("progress of %q", name)
		}
		heard = append(heard, [2]int64{sent, total})
	}
	if err := c.InstallBinary(ctxT(t), "kevasod", prog, []byte("sig")); err != nil {
		t.Fatal(err)
	}
	if len(heard) < 3 || heard[len(heard)-1] != [2]int64{1 << 20, 1 << 20} {
		t.Fatalf("progress heard: %v", heard)
	}
	_, stdins, _ := h.seen()
	if !bytes.Equal(stdins[1], prog) {
		t.Fatalf("the host got %d bytes, not the program's %d", len(stdins[1]), len(prog))
	}
}

func TestProgressReaderTellsEachTenthOnce(t *testing.T) {
	var heard []int64
	r := NewProgressReader(make([]byte, 100), func(sent, total int64) { heard = append(heard, sent) })
	buf := make([]byte, 7)
	for {
		if _, err := r.Read(buf); err == io.EOF {
			break
		}
	}
	if len(heard) < 5 || len(heard) > 11 || heard[len(heard)-1] != 100 {
		t.Fatalf("heard %v", heard)
	}
	for i := 1; i < len(heard); i++ {
		if heard[i] <= heard[i-1] {
			t.Fatalf("heard %v", heard)
		}
	}
	var small []int64
	r = NewProgressReader([]byte("x"), func(sent, total int64) { small = append(small, sent) })
	_, _ = io.ReadAll(r)
	if len(small) != 1 || small[0] != 1 {
		t.Fatalf("a one-byte upload: heard %v", small)
	}
}
