package agent

import "testing"

func TestMacHostParsers(t *testing.T) {
	vm := "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:      6604.\nPages active:    786337.\nPages inactive:  809699.\nPages wired down:  334656.\nPages occupied by compressor:  100000.\n"
	if b, err := vmStatUsed(vm); err != nil || b != (786337+334656+100000)*16384 {
		t.Fatal(b, err)
	}
	io := "      cpu    load average\n us sy id   1m   5m   15m\n 11  4 85  4.35 4.57 3.59\n 20  5 75  4.35 4.57 3.59\n"
	if p, err := iostatBusy(io); err != nil || p != 25 {
		t.Fatal(p, err)
	}
}

// The real host: whatever this Mac says, it says it whole.
func TestMacHostCounters(t *testing.T) {
	h, err := readHostCounters(t.Context())
	if err != nil || h.CPUNow == nil || h.Cores == 0 || h.Memory <= 0 || h.Memory > h.MemoryCapacity {
		t.Fatalf("%+v %v", h, err)
	}
}
