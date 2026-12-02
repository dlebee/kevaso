package v1

import (
	"fmt"
	"slices"
	"testing"
)

// Only a new spec.reset value is a reset request: "" never is, a value already applied (the last
// one, or one of the ResetsKept before it) isn't, and a fresh one (what kvo reset sets) always is.
func TestResetRequested(t *testing.T) {
	var none *SiloImage
	if none.ResetRequested("") || !none.ResetRequested("t1") {
		t.Fatal("no record: \"\" asks for nothing, any value asks for a reset")
	}
	img := &SiloImage{}
	if img.ResetRequested("") {
		t.Error("\"\" asked for a reset")
	}
	img.RecordReset("t1")
	img.RecordReset("t2")
	for v, want := range map[string]bool{"": false, "t1": false, "t2": false, "t3": true} {
		if got := img.ResetRequested(v); got != want {
			t.Errorf("after t1, t2: %q requested %v, want %v", v, got, want)
		}
	}
	if img.Reset != "t2" || !slices.Equal(img.Resets, []string{"t1"}) {
		t.Errorf("record %q %v", img.Reset, img.Resets)
	}
	img.RecordReset("")
	if img.Reset != "t2" {
		t.Errorf("\"\" changed the last applied to %q", img.Reset)
	}
	img.RecordReset("t1") // put back and applied again (after a create, say): last, not twice
	if img.Reset != "t1" || !slices.Equal(img.AppliedResets(), []string{"t2", "t1"}) {
		t.Errorf("t1 again: %q %v", img.Reset, img.AppliedResets())
	}
}

// The record keeps the last ResetsKept values: the oldest go, and only then is putting one of
// them back a new request.
func TestResetsKept(t *testing.T) {
	img := &SiloImage{}
	for i := 1; i <= ResetsKept+2; i++ {
		img.RecordReset(fmt.Sprintf("t%d", i))
	}
	got := img.AppliedResets()
	if len(got) != ResetsKept || got[0] != "t3" || got[len(got)-1] != fmt.Sprintf("t%d", ResetsKept+2) || len(img.Resets) != ResetsKept-1 {
		t.Fatalf("kept %v (Reset %q, Resets %v)", got, img.Reset, img.Resets)
	}
	if !img.ResetRequested("t1") || !img.ResetRequested("t2") {
		t.Error("a value past the cap isn't a new request")
	}
	if img.ResetRequested("t3") {
		t.Error("the oldest kept value is a new request")
	}
}
