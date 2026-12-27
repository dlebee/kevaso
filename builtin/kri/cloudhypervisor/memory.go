package cloudhypervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"kevaso.com/core/sdk/kri"
)

// Dynamic memory (research E071). A VM made with Spec.MemoryMax above its size boots at its size
// with a virtio-mem region for the rest (VMMArgs), and its guest onlines what is plugged as
// movable memory (the seed's bootcmd), so it can be taken back whole. Growing takes the guest
// under a second and costs the host nothing until the guest touches it; taking it back takes a
// second or so and returns the memory at once. Every boot starts at its size again.

// maxMiB is the most a VM made from spec may grow to, in MiB: 0 when it can't grow.
func maxMiB(spec kri.Spec, mem int64) int64 {
	if spec.MemoryMax <= mem {
		return 0
	}
	return spec.MemoryMax >> 20
}

// MemorySize implements kri.MemoryResizer: the size the VM was last resized to, its boot size
// plus what is asked plugged (config.memory size + hotplugged_size). Not memory_actual_size:
// that is what the guest has finished plugging or unplugging, and lags a shrink by seconds. A
// guest that takes memory right after it was asked to give some back looked bigger than it was
// to be, wasn't grown, and was OOM-killed at the size it shrank to.
func (r *Runtime) MemorySize(ctx context.Context, id kri.ID) (int64, error) {
	if _, ok := r.state(id); !ok {
		return 0, fmt.Errorf("%s: %w", id, kri.ErrNotFound)
	}
	n := NamesFor(id)
	if r.active(ctx, n.Unit) != "active" {
		return 0, fmt.Errorf("%s: %w", id, kri.ErrNotRunning)
	}
	out, err := r.Host.Run(ctx, BinDir+"/ch-remote", "--api-socket", n.Socket, "info")
	if err != nil {
		return 0, fmt.Errorf("%s: ch-remote info: %w", id, err)
	}
	return requestedSize(out)
}

// requestedSize reads config.memory size plus hotplugged_size out of ch-remote info.
func requestedSize(info []byte) (int64, error) {
	var v struct {
		Config struct {
			Memory struct {
				Size           int64 `json:"size"`
				HotpluggedSize int64 `json:"hotplugged_size"`
			} `json:"memory"`
		} `json:"config"`
	}
	if err := json.Unmarshal(info, &v); err != nil {
		return 0, fmt.Errorf("ch-remote info: %w", err)
	}
	if v.Config.Memory.Size <= 0 {
		return 0, fmt.Errorf("ch-remote info says no config.memory.size")
	}
	return v.Config.Memory.Size + v.Config.Memory.HotpluggedSize, nil
}

// ResizeMemory implements kri.MemoryResizer: ch-remote resize --memory, held between its size
// and its most, in whole MiB. A VM made without room to grow is left as it is.
func (r *Runtime) ResizeMemory(ctx context.Context, id kri.ID, size int64) error {
	st, ok := r.state(id)
	if !ok {
		return fmt.Errorf("%s: %w", id, kri.ErrNotFound)
	}
	mib, ok := resizeMiB(st, size)
	if !ok {
		return fmt.Errorf("%s: made without room to grow (no memory limit above its request when it was made)", id)
	}
	n := NamesFor(id)
	if r.active(ctx, n.Unit) != "active" {
		return fmt.Errorf("%s: %w", id, kri.ErrNotRunning)
	}
	if out, err := r.Host.Run(ctx, BinDir+"/ch-remote", "--api-socket", n.Socket, "resize", "--memory", strconv.FormatInt(mib, 10)+"M"); err != nil {
		return fmt.Errorf("%s: ch-remote resize --memory %dM: %w: %s", id, mib, err, out)
	}
	return nil
}

// resizeMiB is size, in MiB, held between a VM's size and its most; false when it can't grow.
func resizeMiB(st State, size int64) (int64, bool) {
	if st.MaxMiB <= st.memMiB() {
		return 0, false
	}
	mib := size >> 20
	return min(max(mib, st.memMiB()), st.MaxMiB), true
}
