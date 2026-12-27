package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	meta "kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/sdk/kri"
)

// Dynamic memory (research E071): a VM silo with limits.memory above its request boots at its
// request, which is what the scheduler reserves, and may grow to its limit. After every usage
// pass (UsageEvery, 15 s) the agent looks at each such VM here:
//
//   - what its guest uses: MemTotal less MemAvailable, read in the guest (Exec). Page cache counts
//     as free: the host's own number (the VM's working set) holds the guest's cache too, and would
//     grow every VM that reads files to its limit.
//   - it is grown when it has less than memHeadroom free, up to its limit, while the host has the
//     room: the host's free memory, less memMargin, less what the silos here may still claim of
//     their requests.
//   - it is given back what it doesn't use: down to its use plus memHeadroom, never under its
//     request. Taking back below what a guest uses kills its biggest process (E071), so it is
//     never asked for.
//   - with overRequestTTL, once it has used more than its request for that long it is restarted
//     (restartForMemory): a clean shutdown first, forced when the guest doesn't power off in time
//     (the runtime's Stop), and it boots at its request again. Nothing restarts it sooner, a short
//     host included: the host only stops growing VMs.
//
// A guest that can't be read (it is busy booting, its ssh is down) is left as it is that pass.
//
// 15 s is too slow for a program that takes memory quickly: a guest at 1Gi keeps up with about
// 34 MiB/s, and one taking 160 MiB/s was OOM-killed in its guest before it had grown. So between
// passes the agent also watches every such VM each MemoryWatchEvery (1 s; watchMemory) from the
// host side: the VM's working set, a cgroup read. A guest can't use more than the host holds of
// it (freed pages go back: free page reporting), so while that working set is under the VM's
// size less memHeadroom the guest can't be near its edge and nothing more is done; once it is
// over, the guest is read and grown as above. Only grown: giving back and overRequestTTL stay
// with the pass.

const (
	// memStep is what sizes are rounded to (virtio-mem plugs in blocks).
	memStep = 128 << 20
	// memHeadroomMin is the least a dynamic-memory VM keeps free over what it uses: it grows when
	// it has less, and is never taken below its use plus this. A quarter of its request, if more.
	memHeadroomMin = 512 << 20
	// memMarginMin is the least the host keeps free for itself and its other silos: growing never
	// takes the host's free memory under it. 5% of the host's memory, if more.
	memMarginMin = 1 << 30
	// guestReadTimeout bounds one guest read.
	guestReadTimeout = 5 * time.Second
	// memWatchEvery is how often VMs near their edge are looked at between passes (watchMemory).
	memWatchEvery = time.Second
)

// memState is what the agent last saw and set of one dynamic-memory VM.
type memState struct {
	adjust    sync.Mutex // held while the VM is read and resized (the pass and the watch)
	mu        sync.Mutex
	size      int64 // what its guest has now
	used      int64 // what its guest uses (0: not read yet)
	overSince *time.Time
	due       bool // overRequestTTL ran out: restart it
}

func memoryMax(s *v1.Silo) int64 { return s.Spec.Resources.MemoryMax(s.Spec.Runtime) }

// dynamicMemory reports whether a silo's memory may grow (limits.memory above its request).
func dynamicMemory(s *v1.Silo) bool {
	return memoryMax(s) > s.Spec.Resources.Requested().Memory
}

// memInput is what one decision about a VM's memory is made from.
type memInput struct {
	request, max int64 // its request (and boot size) and its limit
	size         int64 // what its guest has now
	used         int64 // what its guest uses
	room         int64 // what the host can give now (hostRoom)
}

// memTarget is the size a VM is to have: its use plus headroom, held between its request and its
// limit, grown only as far as the host has room, and taken back only when that frees at least a
// headroom's worth (no resize for a little).
func memTarget(in memInput) int64 {
	head := memHeadroom(in.request)
	want := min(max(roundUp(in.used+head), in.request), in.max)
	switch {
	case want > in.size:
		grow := min(want-in.size, roundDown(max(in.room, 0)))
		return in.size + grow
	case in.size-want >= head:
		return want
	}
	return in.size
}

// memHeadroom is what a VM with this request keeps free over what it uses.
func memHeadroom(request int64) int64 { return max(memHeadroomMin, roundUp(request/4)) }

// hostRoom is what a host can give a growing VM: its free memory, less its margin, less what its
// silos may still claim of their requests (reserved by the scheduler, not used yet).
func hostRoom(capacity, used, unclaimed int64) int64 {
	margin := max(memMarginMin, capacity/20)
	return capacity - used - margin - unclaimed
}

// mib is n in whole MiB, as status and logs show a guest's use (not 2168460Ki).
func mib(n int64) string { return v1.FormatBytes(n >> 20 << 20) }

func roundUp(n int64) int64   { return (n + memStep - 1) / memStep * memStep }
func roundDown(n int64) int64 { return n / memStep * memStep }

// adjustMemory looks at every dynamic-memory VM on this host once (after a usage pass).
func (a *Agent) adjustMemory(ctx context.Context) {
	if a.silos == nil {
		return
	}
	a.usage.mu.Lock()
	host := a.usage.host[1]
	readings := a.usage.silos
	a.usage.mu.Unlock()
	var here []*v1.Silo
	var unclaimed int64
	for _, o := range a.silos.List() {
		s := o.(*v1.Silo)
		if s.Status.Host != a.HostName || s.DeletionTimestamp != nil {
			continue
		}
		r, ok := readings[usageKey{s.Spec.Runtime, idOf(s)}]
		if !ok || r[1].err != nil {
			continue
		}
		req := s.Spec.Resources.Requested().Memory
		if m := r[1].u.Memory; m < req {
			unclaimed += req - m
		}
		if dynamicMemory(s) && s.Status.Phase == PhaseRunning {
			here = append(here, s)
		}
	}
	keep := map[string]bool{}
	for _, s := range here {
		keep[s.UID] = true
	}
	a.memory.Range(func(k, _ any) bool { // stopped, moved away or gone: it boots at its request next time
		if !keep[k.(string)] {
			a.memory.Delete(k)
		}
		return true
	})
	if len(here) == 0 {
		return
	}
	a.memUnclaimed.Store(unclaimed)
	room := int64(0)
	if host.err == nil && host.c.MemoryCapacity > 0 {
		room = hostRoom(host.c.MemoryCapacity, host.c.Memory, unclaimed)
	}
	for _, s := range here {
		ms := a.memState(s)
		ms.adjust.Lock()
		grown := a.adjustOne(ctx, s, room, false)
		ms.adjust.Unlock()
		room -= grown
	}
}

// RunMemoryWatch watches dynamic-memory VMs between usage passes until ctx ends (Run starts it).
func (a *Agent) RunMemoryWatch(ctx context.Context) {
	every := a.MemoryWatchEvery
	if every == 0 {
		every = memWatchEvery
	}
	if every < 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.watchMemory(ctx)
	}
}

// watchMemory grows the dynamic-memory VMs here that may be near their edge: those whose
// working set on the host is over their size less their headroom (their guest is read then).
// Only VMs a usage pass has looked at are watched (their size is known).
func (a *Agent) watchMemory(ctx context.Context) {
	if a.silos == nil {
		return
	}
	byUID := map[string]*v1.Silo{}
	a.memory.Range(func(k, _ any) bool {
		byUID[k.(string)] = nil
		return true
	})
	if len(byUID) == 0 {
		return
	}
	for _, o := range a.silos.List() {
		s := o.(*v1.Silo)
		if _, ok := byUID[s.UID]; ok && s.Status.Host == a.HostName && s.DeletionTimestamp == nil &&
			s.Status.Phase == PhaseRunning && dynamicMemory(s) {
			byUID[s.UID] = s
		}
	}
	for _, s := range byUID {
		if s == nil || !a.nearEdge(ctx, s) {
			continue
		}
		ms := a.memState(s)
		if !ms.adjust.TryLock() { // the pass is at it now
			continue
		}
		a.adjustOne(ctx, s, a.watchRoom(ctx), true)
		ms.adjust.Unlock()
	}
}

// nearEdge reports whether a VM's guest may be within its headroom of its size: what the host
// holds of it (its working set) is over its size less its headroom. Not read: no.
func (a *Agent) nearEdge(ctx context.Context, s *v1.Silo) bool {
	v, ok := a.memory.Load(s.UID)
	if !ok {
		return false
	}
	ms := v.(*memState)
	ms.mu.Lock()
	size := ms.size
	ms.mu.Unlock()
	if size == 0 || size >= memoryMax(s) {
		return false // not looked at yet, or it can't grow
	}
	u, ok := a.Runtimes[s.Spec.Runtime].(kri.Usager)
	if !ok {
		return false
	}
	rctx, cancel := context.WithTimeout(ctx, usageReadTimeout)
	defer cancel()
	use, err := u.Usage(rctx, idOf(s))
	if err != nil {
		return false
	}
	return use.Memory+memHeadroom(s.Spec.Resources.Requested().Memory) > size
}

// watchRoom is what the host can give now: its own numbers read again, less what the last pass
// found its silos may still claim.
func (a *Agent) watchRoom(ctx context.Context) int64 {
	var c HostCounters
	var err error
	if a.HostUsage != nil {
		c, err = a.HostUsage(ctx)
	} else {
		c, err = readHostCounters(ctx)
	}
	if err != nil || c.MemoryCapacity == 0 {
		return 0
	}
	return hostRoom(c.MemoryCapacity, c.Memory, a.memUnclaimed.Load())
}

// adjustOne decides one VM's memory and says how much it grew; growOnly keeps it from being
// taken back (the watch). The caller holds its memState's adjust.
func (a *Agent) adjustOne(ctx context.Context, s *v1.Silo, room int64, growOnly bool) int64 {
	rt, ok := a.Runtimes[s.Spec.Runtime]
	if !ok {
		return 0
	}
	mr, ok := rt.(kri.MemoryResizer)
	if !ok {
		return 0
	}
	id := idOf(s)
	size, err := mr.MemorySize(ctx, id)
	if err != nil {
		return 0
	}
	gctx, cancel := context.WithTimeout(ctx, guestReadTimeout)
	used, err := guestUsed(gctx, rt, id)
	cancel()
	if err != nil {
		return 0
	}
	req := s.Spec.Resources.Requested().Memory
	target := memTarget(memInput{request: req, max: memoryMax(s), size: size, used: used, room: room})
	if growOnly && target < size {
		target = size
	}
	if target != size {
		if err := mr.ResizeMemory(ctx, id, target); err != nil {
			a.log("silo %s/%s: memory %s → %s: %v", s.Namespace, s.Name, v1.FormatBytes(size), v1.FormatBytes(target), err)
			target = size
		} else {
			a.log("silo %s/%s: memory %s → %s (it uses %s; request %s, limit %s)", s.Namespace, s.Name,
				v1.FormatBytes(size), v1.FormatBytes(target), mib(used), v1.FormatBytes(req), v1.FormatBytes(memoryMax(s)))
		}
	}
	if a.noteMemory(s, target, used) && a.engine != nil {
		a.engine.Changed(engine.Key{Kind: "Silo", Namespace: s.Namespace, Name: s.Name})
	}
	return max(target-size, 0)
}

// noteMemory records what a VM has and uses now, and when it went over its request; it says
// whether its status is to be written again (its size changed, it went over or back, or its
// TTL ran out).
func (a *Agent) noteMemory(s *v1.Silo, size, used int64) bool {
	ms := a.memState(s)
	ms.mu.Lock()
	defer ms.mu.Unlock()
	changed := ms.size != size || ms.used == 0
	ms.size, ms.used = size, used
	now := a.now()
	switch over := used > s.Spec.Resources.Requested().Memory; {
	case over && ms.overSince == nil:
		ms.overSince, changed = &now, true
	case !over && ms.overSince != nil:
		ms.overSince, changed = nil, true
	}
	if ttl := s.Spec.Resources.OverRequestAfter(); ttl > 0 && ms.overSince != nil && !ms.due && now.Sub(*ms.overSince) >= ttl {
		ms.due, changed = true, true
	}
	return changed
}

// memState is a VM's state here, made on first use from its status (a restart of the agent
// keeps when it went over its request).
func (a *Agent) memState(s *v1.Silo) *memState {
	if v, ok := a.memory.Load(s.UID); ok {
		return v.(*memState)
	}
	ms := &memState{}
	if m := s.Status.Memory; m != nil && m.OverRequestSince != nil {
		t := *m.OverRequestSince
		ms.overSince = &t
	}
	v, _ := a.memory.LoadOrStore(s.UID, ms)
	return v.(*memState)
}

// memoryRestartDue reports whether overRequestTTL ran out for a silo running here.
func (a *Agent) memoryRestartDue(s *v1.Silo) bool {
	v, ok := a.memory.Load(s.UID)
	if !ok || s.Spec.Resources.OverRequestAfter() == 0 {
		return false
	}
	ms := v.(*memState)
	ms.mu.Lock()
	defer ms.mu.Unlock()
	return ms.due
}

// memoryStatus writes a dynamic-memory VM's status.memory from what was last seen here.
func (a *Agent) memoryStatus(s *v1.Silo, st *v1.SiloStatus) {
	if !dynamicMemory(s) {
		st.Memory = nil
		return
	}
	v, ok := a.memory.Load(s.UID)
	if !ok {
		return
	}
	ms := v.(*memState)
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if st.Memory == nil {
		st.Memory = &v1.SiloMemory{}
	}
	st.Memory.Size = v1.FormatBytes(ms.size)
	if ms.used > 0 {
		st.Memory.Used = mib(ms.used)
	}
	st.Memory.OverRequestSince = ms.overSince
}

// restartForMemory restarts a VM that used more than its memory request for longer than its
// overRequestTTL, where it is: recorded first (status.memory, the Ready condition says why), then
// stopped (a clean shutdown, forced when its guest doesn't power off in time), and started again
// by the next reconcile at its request.
func (a *Agent) restartForMemory(ctx context.Context, rt kri.Runtime, s *v1.Silo) error {
	ms := a.memState(s)
	ms.mu.Lock()
	since, used := ms.overSince, ms.used
	ms.mu.Unlock()
	req := s.Spec.Resources.Requested().Memory
	why := fmt.Sprintf("it used more than its memory request %s for %s (overRequestTTL %s; %s now)", v1.FormatBytes(req),
		overFor(since, a.now()), s.Spec.Resources.OverRequestTTL, mib(used))
	a.log("silo %s/%s: %s: restarting it at its request", s.Namespace, s.Name, why)
	now := a.now()
	if err := a.setStatus(ctx, s, func(st *v1.SiloStatus) {
		if st.Memory == nil {
			st.Memory = &v1.SiloMemory{}
		}
		st.Memory.Restarts++
		st.Memory.LastRestart, st.Memory.OverRequestSince = &now, nil
		st.Memory.Size, st.Memory.Used = v1.FormatBytes(req), ""
		st.Phase, st.StartedAt, st.Probes = PhaseStarting, nil, nil
		setCond(st, "Ready", meta.ConditionFalse, "MemoryRestart", why+": restarting it at its request on "+a.HostName, s.Generation, now)
	}); err != nil {
		return err
	}
	a.memory.Delete(s.UID) // it boots at its request: a fresh start
	a.probed.Delete(s.UID)
	a.stoppedByUs(s.UID)
	if err := rt.Stop(ctx, idOf(s)); err != nil && !errors.Is(err, kri.ErrNotFound) {
		return fmt.Errorf("stop for a memory restart: %w", err)
	}
	a.guestMounted.Delete(s.UID) // its guest mounts its volumes again at this boot
	a.delivered.Delete(s.UID)    // and gets its secrets again: a VM's /run is fresh
	return nil
}

func overFor(since *time.Time, now time.Time) string {
	if since == nil {
		return "its TTL"
	}
	return now.Sub(*since).Round(time.Second).String()
}

// guestUsed is what a guest uses: MemTotal less MemAvailable, from its /proc/meminfo.
func guestUsed(ctx context.Context, rt kri.Runtime, id kri.ID) (int64, error) {
	var out, errOut bytes.Buffer
	code, err := rt.Exec(ctx, id, kri.ExecRequest{Command: []string{"cat", "/proc/meminfo"}, Stdout: &out, Stderr: &errOut})
	if err != nil {
		return 0, err
	}
	if code != 0 {
		return 0, fmt.Errorf("cat /proc/meminfo: exit %d: %s", code, strings.TrimSpace(errOut.String()))
	}
	return meminfoUsed(out.Bytes())
}

// meminfoUsed reads MemTotal less MemAvailable out of /proc/meminfo, in bytes.
func meminfoUsed(b []byte) (int64, error) {
	var total, avail int64 = -1, -1
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		v, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = v << 10
		case "MemAvailable:":
			avail = v << 10
		}
	}
	if total <= 0 || avail < 0 || avail > total {
		return 0, fmt.Errorf("/proc/meminfo has no MemTotal and MemAvailable")
	}
	return total - avail, nil
}
