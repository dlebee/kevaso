package agent

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
)

// Usage (`kvo top`): every UsageEvery the agent reads each running silo's counters through its
// runtime (kri.Usager) and the host's own, and keeps the last two readings of each in memory.
// Nothing is written anywhere, so a restart loses one window and there is no history. A question
// over the tunnel (client.OpUsage) answers from those readings at once: CPU is the difference of
// the last two over the time between them.

// HostCounters are a host's own numbers at one moment: CPUSeconds is cumulative busy CPU time
// (Linux), or CPUNow the cores in use right now where the host gives no counter (a Mac).
type HostCounters struct {
	CPUSeconds     float64
	CPUNow         *float64
	Cores          int
	Memory         int64
	MemoryCapacity int64
}

type usageReading struct {
	at  time.Time
	u   kri.Usage
	err error
}

type usageKey struct {
	runtime string
	id      kri.ID
}

type hostReading struct {
	at  time.Time
	c   HostCounters
	err error
}

type usages struct {
	mu         sync.Mutex
	silos      map[usageKey][2]usageReading // [previous, latest]
	host       [2]hostReading
	hostTimes  int
	sampleTime time.Duration // how long the last pass took (for the soak)
}

// RunUsage samples until ctx ends (Run starts it).
func (a *Agent) RunUsage(ctx context.Context) {
	every := a.UsageEvery
	if every == 0 {
		every = v1.UsageWindow
	}
	if every < 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		a.sampleUsage(ctx, time.Now())
		a.adjustMemory(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// usageReadTimeout bounds one silo's read: a runtime that hangs costs that silo its number, not
// the whole pass.
const usageReadTimeout = 5 * time.Second

// sampleUsage reads every silo of every runtime once, and the host.
func (a *Agent) sampleUsage(ctx context.Context, now time.Time) {
	start := time.Now()
	seen := map[usageKey]usageReading{}
	for name, rt := range a.Runtimes {
		u, ok := rt.(kri.Usager)
		if !ok || a.RuntimeReady != nil && !a.RuntimeReady(name) {
			continue
		}
		ids, err := rt.List(ctx)
		if err != nil {
			continue
		}
		for _, id := range ids {
			rctx, cancel := context.WithTimeout(ctx, usageReadTimeout)
			v, err := u.Usage(rctx, id)
			cancel()
			seen[usageKey{name, id}] = usageReading{at: now, u: v, err: err}
		}
	}
	var host hostReading
	if a.HostUsage != nil {
		host.c, host.err = a.HostUsage(ctx)
	} else {
		host.c, host.err = readHostCounters(ctx)
	}
	host.at = now
	a.usage.mu.Lock()
	defer a.usage.mu.Unlock()
	prev := a.usage.silos
	a.usage.silos = make(map[usageKey][2]usageReading, len(seen))
	for k, r := range seen {
		a.usage.silos[k] = [2]usageReading{prev[k][1], r}
	}
	a.usage.host = [2]hostReading{a.usage.host[1], host}
	a.usage.hostTimes++
	a.usage.sampleTime = time.Since(start)
}

// answerUsage answers a usage question from the latest readings. A silo not read yet (started
// since the last pass) is read now, for its memory; its CPU needs a second reading.
func (a *Agent) answerUsage(ctx context.Context, q client.UsageQuery) client.UsageAnswer {
	var ans client.UsageAnswer
	for _, s := range q.Silos {
		k := usageKey{s.Runtime, kri.ID{Namespace: s.Namespace, Name: s.Name, UID: s.UID}}
		a.usage.mu.Lock()
		r, ok := a.usage.silos[k]
		a.usage.mu.Unlock()
		if !ok {
			r[1] = a.readNow(ctx, k)
		}
		ans.Silos = append(ans.Silos, siloUsage(r))
	}
	if q.Host {
		a.usage.mu.Lock()
		h, n := a.usage.host, a.usage.hostTimes
		a.usage.mu.Unlock()
		hu := hostUsage(h, n)
		ans.Host = &hu
	}
	return ans
}

func (a *Agent) readNow(ctx context.Context, k usageKey) usageReading {
	r := usageReading{at: time.Now()}
	rt, ok := a.Runtimes[k.runtime]
	if !ok {
		r.err = fmt.Errorf("runtime %s isn't on this host", k.runtime)
		return r
	}
	u, ok := rt.(kri.Usager)
	if !ok {
		r.err = fmt.Errorf("%w: runtime %s doesn't report usage", kri.ErrNoUsage, k.runtime)
		return r
	}
	rctx, cancel := context.WithTimeout(ctx, usageReadTimeout)
	defer cancel()
	r.u, r.err = u.Usage(rctx, k.id)
	return r
}

// siloUsage turns a silo's last two readings into its usage.
func siloUsage(r [2]usageReading) v1.SiloUsage {
	prev, last := r[0], r[1]
	var out v1.SiloUsage
	if last.err != nil {
		out.Unknown = unknownWhy(last.err)
		return out
	}
	at := last.at.UTC()
	mem := last.u.Memory
	out.SampledAt, out.Memory, out.MemoryLimit, out.MemoryNote, out.OOMKills = &at, &mem, last.u.MemoryLimit, last.u.MemoryNote, last.u.OOMKills
	if prev.err == nil && !prev.at.IsZero() && last.at.After(prev.at) && last.u.CPUSeconds >= prev.u.CPUSeconds {
		w := last.at.Sub(prev.at)
		cpu := (last.u.CPUSeconds - prev.u.CPUSeconds) / w.Seconds()
		out.CPU, out.Window = &cpu, w.Round(time.Second).String()
	}
	return out
}

func hostUsage(h [2]hostReading, times int) v1.HostUsage {
	prev, last := h[0], h[1]
	var out v1.HostUsage
	if times == 0 {
		out.Unknown = "not read yet"
		return out
	}
	if last.err != nil {
		out.Unknown = unknownWhy(last.err)
		return out
	}
	at := last.at.UTC()
	mem := last.c.Memory
	out.SampledAt, out.Memory, out.MemoryCapacity, out.CPUCapacity = &at, &mem, last.c.MemoryCapacity, last.c.Cores
	switch {
	case last.c.CPUNow != nil:
		cpu := *last.c.CPUNow
		out.CPU = &cpu
	case times > 1 && prev.err == nil && last.at.After(prev.at) && last.c.CPUSeconds >= prev.c.CPUSeconds:
		w := last.at.Sub(prev.at)
		cpu := (last.c.CPUSeconds - prev.c.CPUSeconds) / w.Seconds()
		out.CPU, out.Window = &cpu, w.Round(time.Second).String()
	}
	return out
}

// HostSampler reads a host's own numbers every UsageWindow and keeps the last two, as the agent
// does for its host: for a control plane with no worker, which has no agent to ask.
type HostSampler struct {
	Read func(context.Context) (HostCounters, error) // nil: this machine's

	mu    sync.Mutex
	h     [2]hostReading // [previous, latest]
	times int
}

// Run samples until ctx ends.
func (s *HostSampler) Run(ctx context.Context) {
	t := time.NewTicker(v1.UsageWindow)
	defer t.Stop()
	for {
		s.Sample(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Sample reads the host once.
func (s *HostSampler) Sample(ctx context.Context, now time.Time) {
	var r hostReading
	if s.Read != nil {
		r.c, r.err = s.Read(ctx)
	} else {
		r.c, r.err = readHostCounters(ctx)
	}
	r.at = now
	s.mu.Lock()
	defer s.mu.Unlock()
	s.h = [2]hostReading{s.h[1], r}
	s.times++
}

// Usage is the host's usage from the last two readings.
func (s *HostSampler) Usage() v1.HostUsage {
	s.mu.Lock()
	h, n := s.h, s.times
	s.mu.Unlock()
	return hostUsage(h, n)
}

// unknownWhy is what a usage reading's error says to a person.
func unknownWhy(err error) string {
	switch {
	case errors.Is(err, kri.ErrNotRunning):
		return "not running"
	case errors.Is(err, kri.ErrNotFound):
		return "not on its host"
	case errors.Is(err, kri.ErrNoUsage):
		return err.Error()
	}
	return "can't read it: " + err.Error()
}
