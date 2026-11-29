package container

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"kevaso.com/core/builtin/kri/hostusage"
	"kevaso.com/core/sdk/kri"
)

// Usage implements kri.Usager: the main container's own cgroup (E059: docker's
// system.slice/docker-ID.scope, podman's machine.slice/libpod-ID.scope), found once from its
// process and remembered while it exists. Reading it is a few files; the engine is asked again
// only when the cgroup has gone (the container stopped, or was made again).
func (r *Runtime) Usage(ctx context.Context, id kri.ID) (kri.Usage, error) {
	s, ok, err := r.loadState(id)
	if err != nil {
		return kri.Usage{}, err
	}
	if !ok {
		return kri.Usage{}, fmt.Errorf("%s: %w", id, kri.ErrNotFound)
	}
	if dir := r.cgroups.Get(id); dir != "" {
		u, err := hostusage.Cgroup(r.Host.ReadFile, dir)
		if err == nil {
			return withLimit(u, s.Memory), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return kri.Usage{}, err
		}
		r.cgroups.Forget(id)
	}
	st, pid, err := r.inspect(ctx, NamesFor(id).Main)
	if err != nil {
		return kri.Usage{}, err
	}
	if st != "running" || pid == 0 {
		return kri.Usage{}, fmt.Errorf("%s: %w", id, kri.ErrNotRunning)
	}
	dir, err := hostusage.CgroupOf(r.Host.ReadFile, pid)
	if err != nil {
		return kri.Usage{}, err
	}
	u, err := hostusage.Cgroup(r.Host.ReadFile, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return kri.Usage{}, fmt.Errorf("%s: %w (its cgroup %s went as it was read)", id, kri.ErrNotRunning, dir)
	}
	if err != nil {
		return kri.Usage{}, err
	}
	r.cgroups.Set(id, dir)
	return withLimit(u, s.Memory), nil
}

// withLimit: the container's own memory.max, or the silo's memory where the engine set none.
func withLimit(u kri.Usage, memory int64) kri.Usage {
	if u.MemoryLimit == 0 {
		u.MemoryLimit = memory
	}
	return u
}
