package tart

import (
	"context"
	"errors"
	"strings"
	"testing"

	"kevaso.com/core/sdk/kri"
)

const vmPath = "/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine"

// A tart silo's usage is its VM process: found by the disk it holds, CPU from ps, memory its
// footprint, labelled as the VM's size on the Mac.
func TestUsageIsTheVMProcess(t *testing.T) {
	ctx := context.Background()
	m := newMac()
	r := rt(m)
	id := kri.ID{Namespace: "ios", Name: "build", UID: "u-1"}
	if _, err := r.Usage(ctx, id); !errors.Is(err, kri.ErrNotFound) {
		t.Fatalf("absent: %v", err)
	}
	if err := r.save(state{ID: id, VM: vmName(id), Memory: 4 << 30, Running: true, Started: true}); err != nil {
		t.Fatal(err)
	}
	alive, cpu := map[string]bool{}, "0:10.09"
	m.host = func(name string, args []string) (string, int, bool) {
		switch name {
		case "lsof":
			return "p500\nn/Users/me/.tart/vms/other/disk.img\np65638\nn/Users/me/.tart/vms/" + vmName(id) + "/disk.img\n", 0, true
		case "ps":
			if alive[args[len(args)-1]] {
				return "  " + cpu + " " + vmPath + "\n", 0, true
			}
			return "", 1, true
		case "footprint":
			return "====\ncom.apple.Virtualization.VirtualMachine [65638]: 64-bit    Footprint: 4117 MB (16384 bytes per page)\n====\n", 0, true
		}
		return "", 0, false
	}
	if _, err := r.Usage(ctx, id); !errors.Is(err, kri.ErrNotRunning) {
		t.Fatalf("no VM process: %v", err)
	}
	alive["65638"] = true
	u, err := r.Usage(ctx, id)
	if err != nil || u.CPUSeconds != 10.09 || u.Memory != 4117<<20 || u.MemoryLimit != 4<<30 || u.MemoryNote != FootprintNote {
		t.Fatalf("%+v %v", u, err)
	}
	lsofs := strings.Count(strings.Join(m.cmds, "\n"), "lsof")
	cpu = "1:02:03.50"
	if u, err = r.Usage(ctx, id); err != nil || u.CPUSeconds != 3723.5 {
		t.Fatalf("second read: %+v %v", u, err)
	}
	if n := strings.Count(strings.Join(m.cmds, "\n"), "lsof"); n != lsofs {
		t.Fatal("the second read looked for the VM process again: it should remember it")
	}
}

func TestPSTime(t *testing.T) {
	for in, want := range map[string]float64{"0:54.78": 54.78, "61:00.00": 3660, "1:02:03.50": 3723.5, "2-00:00:01.00": 172801} {
		if got, err := psTime(in); err != nil || got < want-1e-9 || got > want+1e-9 {
			t.Errorf("%s: %v %v, want %v", in, got, err, want)
		}
	}
}
