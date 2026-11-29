package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/kri/fake"
)

// CPU is the difference of the last two readings over the time between them; memory is the
// latest reading; nothing is kept for a silo no runtime lists any more.
func TestUsageFromTheLastTwoReadings(t *testing.T) {
	ctx := context.Background()
	rt := fake.New()
	id := kri.ID{Namespace: "ai", Name: "dev", UID: "u1"}
	_ = rt.Create(ctx, kri.Spec{ID: id, Memory: 8 << 30})
	_ = rt.Start(ctx, id)
	cpu := 100.0
	rt.UsageOf = func(kri.ID) kri.Usage { return kri.Usage{CPUSeconds: cpu, Memory: 5 << 30, MemoryLimit: 8 << 30} }
	host := 1000.0
	a := &Agent{Runtimes: map[string]kri.Runtime{"cloud-hypervisor": rt}, HostUsage: func(context.Context) (HostCounters, error) {
		return HostCounters{CPUSeconds: host, Cores: 16, Memory: 9 << 30, MemoryCapacity: 62 << 30}, nil
	}}
	q := client.UsageQuery{Silos: []client.UsageSilo{{Namespace: "ai", Name: "dev", UID: "u1", Runtime: "cloud-hypervisor"}}, Host: true}

	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	a.sampleUsage(ctx, t0)
	ans := a.answerUsage(ctx, q)
	if s := ans.Silos[0]; s.CPU != nil || s.Memory == nil || *s.Memory != 5<<30 || s.MemoryLimit != 8<<30 {
		t.Fatalf("after one reading (memory, no CPU yet): %+v", s)
	}
	if ans.Host.CPU != nil || *ans.Host.Memory != 9<<30 || ans.Host.CPUCapacity != 16 {
		t.Fatalf("host after one reading: %+v", ans.Host)
	}

	cpu, host = 106.15, 1028.5 // 0.41 cores of the silo, 1.9 of the host, over 15 s
	a.sampleUsage(ctx, t0.Add(15*time.Second))
	ans = a.answerUsage(ctx, q)
	if s := ans.Silos[0]; s.CPU == nil || *s.CPU < 0.409 || *s.CPU > 0.411 || s.Window != "15s" {
		t.Fatalf("after two readings: %+v", s)
	}
	if h := ans.Host; h.CPU == nil || *h.CPU < 1.89 || *h.CPU > 1.91 {
		t.Fatalf("host after two readings: %+v", h)
	}

	// Restarted (its counter went back): no CPU for that window rather than a negative one.
	cpu = 1
	a.sampleUsage(ctx, t0.Add(30*time.Second))
	if s := a.answerUsage(ctx, q).Silos[0]; s.CPU != nil {
		t.Fatalf("after a restart: %+v", s)
	}

	_ = rt.Stop(ctx, id)
	a.sampleUsage(ctx, t0.Add(45*time.Second))
	if s := a.answerUsage(ctx, q).Silos[0]; s.Unknown != "not running" || s.Memory != nil {
		t.Fatalf("stopped: %+v", s)
	}
	_ = rt.Delete(ctx, id)
	a.sampleUsage(ctx, t0.Add(60*time.Second))
	if len(a.usage.silos) != 0 {
		t.Fatalf("a deleted silo's readings are kept: %v", a.usage.silos)
	}
	if s := a.answerUsage(ctx, q).Silos[0]; s.Unknown != "not on its host" {
		t.Fatalf("deleted: %+v", s)
	}
}

// A silo started since the last pass is read when asked: its memory now, its CPU after the
// next pass. A runtime that can't tell says why.
func TestUsageOfASiloNotSampledYet(t *testing.T) {
	ctx := context.Background()
	rt := fake.New()
	id := kri.ID{Namespace: "ai", Name: "new", UID: "u2"}
	_ = rt.Create(ctx, kri.Spec{ID: id, Memory: 1 << 30})
	_ = rt.Start(ctx, id)
	a := &Agent{Runtimes: map[string]kri.Runtime{"docker": rt}, HostUsage: func(context.Context) (HostCounters, error) {
		return HostCounters{}, errors.New("no host here")
	}}
	ans := a.answerUsage(ctx, client.UsageQuery{Silos: []client.UsageSilo{
		{Namespace: "ai", Name: "new", UID: "u2", Runtime: "docker"},
		{Namespace: "ai", Name: "x", UID: "u3", Runtime: "podman"},
	}, Host: true})
	if s := ans.Silos[0]; s.Memory == nil || *s.Memory != 64<<20 || s.CPU != nil {
		t.Fatalf("not sampled yet: %+v", s)
	}
	if s := ans.Silos[1]; s.Unknown == "" {
		t.Fatalf("a runtime the host doesn't have: %+v", s)
	}
	if ans.Host.Unknown != "not read yet" {
		t.Fatalf("host before its first pass: %+v", ans.Host)
	}
	if why := unknownWhy(errors.Join(kri.ErrNoUsage, errors.New("cgroup v1"))); why == "not running" || why == "" {
		t.Fatal(why)
	}
}
