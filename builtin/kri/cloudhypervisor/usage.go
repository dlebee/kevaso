package cloudhypervisor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"kevaso.com/core/builtin/kri/hostusage"
	"kevaso.com/core/sdk/kri"
)

// unitCgroup is where systemd puts a unit of Kevaso's (system.slice: its units name no slice).
func unitCgroup(unit string) string { return hostusage.Root + "/system.slice/" + unit }

// Usage implements kri.Usager: the VMM unit's cgroup (the VMM and its threads), plus its folder
// volumes' virtiofsd units (E057: within 3% of the guest's own CPU count). Memory is the unit's
// working set: what the VM costs the host, guest pages it hasn't reported free yet included (the
// balloon's free page reporting gives them back). The VM's size is its limit; the unit has no
// memory.max, and a guest's out-of-memory kills are its own kernel's, not counted here.
func (r *Runtime) Usage(_ context.Context, id kri.ID) (kri.Usage, error) {
	st, ok, err := r.readState(id)
	if err != nil {
		return kri.Usage{}, err
	}
	if !ok {
		return kri.Usage{}, fmt.Errorf("%s: %w", id, kri.ErrNotFound)
	}
	n := NamesFor(id)
	u, err := hostusage.Cgroup(r.Host.ReadFile, unitCgroup(n.Unit))
	if errors.Is(err, fs.ErrNotExist) {
		if v2 := hostusage.CheckV2(r.Host.ReadFile); v2 != nil {
			return kri.Usage{}, v2
		}
		return kri.Usage{}, fmt.Errorf("%s: %w", id, kri.ErrNotRunning)
	}
	if err != nil {
		return kri.Usage{}, err
	}
	u.MemoryLimit, u.OOMKills = st.memMiB()<<20, 0
	shares, _ := r.Host.Glob(unitCgroup(strings.TrimSuffix(n.Unit, ".service")+"-fs-*.service") + "/cpu.stat")
	for _, f := range shares {
		d := path.Dir(f)
		if v, err := hostusage.Cgroup(r.Host.ReadFile, d); err == nil {
			u.CPUSeconds += v.CPUSeconds
			u.Memory += v.Memory
		} else if !errors.Is(err, fs.ErrNotExist) {
			return kri.Usage{}, fmt.Errorf("%s: %w", path.Base(d), err)
		}
	}
	return u, nil
}
