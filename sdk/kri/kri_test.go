package kri

import "testing"

// A VM can't have part of a vCPU: its request is rounded up.
func TestVCPUs(t *testing.T) {
	for milli, want := range map[int64]int{0: 0, 1: 1, 500: 1, 1000: 1, 1001: 2, 2500: 3, 4000: 4} {
		if got := VCPUs(milli); got != want {
			t.Errorf("VCPUs(%d) = %d, want %d", milli, got, want)
		}
	}
}
