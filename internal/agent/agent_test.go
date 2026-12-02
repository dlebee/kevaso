package agent_test

import (
	"context"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/store"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/kri/fake"
)

type env struct {
	c   *client.Client
	rt  *fake.Runtime
	ctx context.Context
}

func setup(t *testing.T) *env {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	srv, _ := apiserver.New(store.NewMemory(0), clock.Real{})
	ts := httptest.NewServer(srv)
	t.Cleanup(func() { cancel(); ts.Close() })
	c := client.New(ts.URL)
	_ = c.Create(ctx, &v1.Namespace{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Namespace"}, ObjectMeta: meta.ObjectMeta{Name: "dev"}})
	rt := fake.New()
	rt.Handler = func(_ kri.ID, cmd []string, _ []byte) (string, int) {
		if strings.Contains(strings.Join(cmd, " "), "make it fail") {
			return "boom: the step broke", 7
		}
		return "", 0
	}
	a := &agent.Agent{Client: c, HostName: "hv1", Runtimes: map[string]kri.Runtime{"cloud-hypervisor": rt}, Clock: clock.Real{}}
	agent.RunForTest(t, ctx, a)
	return &env{c: c, rt: rt, ctx: ctx}
}

// place creates a silo already scheduled on host (what the scheduler would write).
func (e *env) place(t *testing.T, name, host string, init *v1.Init) {
	t.Helper()
	s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "dev"},
		Spec: v1.SiloSpec{Runtime: "cloud-hypervisor", VM: &v1.VMSource{Image: "ubuntu-24.04"}, Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}}, Init: init}}
	if err := e.c.Create(e.ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Status.Host, s.Status.Phase = host, "Scheduled"
	if err := e.c.UpdateStatus(e.ctx, s); err != nil {
		t.Fatal(err)
	}
}

// edit is a person's change of the silo's spec: on what is stored now, read again on a conflict
// (the agent writes the silo's status meanwhile).
func (e *env) edit(t *testing.T, name string, f func(*v1.Silo)) {
	t.Helper()
	for attempt := 0; ; attempt++ {
		var cur v1.Silo
		if err := e.c.Get(e.ctx, "Silo", "dev", name, &cur); err != nil {
			t.Fatal(err)
		}
		f(&cur)
		err := e.c.Update(e.ctx, &cur)
		if err == nil {
			return
		}
		if !client.IsConflict(err) || attempt > 20 {
			t.Fatal(err)
		}
	}
}

func (e *env) wait(t *testing.T, name string, ok func(*v1.Silo) bool) *v1.Silo {
	t.Helper()
	for {
		var s v1.Silo
		if err := e.c.Get(e.ctx, "Silo", "dev", name, &s); err == nil && ok(&s) {
			return &s
		}
		select {
		case <-e.ctx.Done():
			var s v1.Silo
			_ = e.c.Get(context.Background(), "Silo", "dev", name, &s)
			t.Fatalf("%s never got there: %+v", name, s.Status)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestRunsASiloAndItsInitStepsThenReady(t *testing.T) {
	e := setup(t)
	e.place(t, "web", "hv1", &v1.Init{Steps: []v1.InitStep{
		{Name: "tools", Run: "apt-get install -y git"},
		{Name: "check", Shell: "python3", Run: "print('ok')"},
	}})
	s := e.wait(t, "web", func(s *v1.Silo) bool { return meta.IsTrue(s.Status.Conditions, "Ready") })
	if s.Status.Phase != agent.PhaseRunning || s.Status.SiloIP == "" {
		t.Fatalf("status %+v", s.Status)
	}
	if len(s.Status.Init) != 2 || s.Status.Init[0].State != "Done" || s.Status.Init[1].State != "Done" {
		t.Fatalf("init %+v", s.Status.Init)
	}
	// The order the runtime saw: create, start, then nothing else needed.
	if !slices.Contains(e.rt.CallLog(), "create dev/web") || !slices.Contains(e.rt.CallLog(), "start dev/web") {
		t.Fatalf("runtime calls %v", e.rt.CallLog())
	}
}

func TestAFailedStepStopsTheRestAndIsReported(t *testing.T) {
	e := setup(t)
	e.place(t, "bad", "hv1", &v1.Init{Steps: []v1.InitStep{
		{Name: "one", Run: "true"},
		{Name: "two", Run: "make it fail"},
		{Name: "three", Run: "never runs"},
	}})
	s := e.wait(t, "bad", func(s *v1.Silo) bool { return meta.IsTrue(s.Status.Conditions, "InitFailed") })
	if meta.IsTrue(s.Status.Conditions, "Ready") {
		t.Fatal("a silo whose init failed is Ready")
	}
	c := meta.FindCondition(s.Status.Conditions, "InitFailed")
	if !strings.Contains(c.Message, "step two exited 7") || !strings.Contains(c.Message, "boom") {
		t.Fatalf("InitFailed message %q", c.Message)
	}
	for _, st := range s.Status.Init {
		if st.Name == "three" {
			t.Fatalf("a step after the failure ran: %+v", s.Status.Init)
		}
	}
}

func TestIgnoresSilosOnOtherHosts(t *testing.T) {
	e := setup(t)
	e.place(t, "elsewhere", "hv2", nil)
	e.place(t, "mine", "hv1", nil)
	e.wait(t, "mine", func(s *v1.Silo) bool { return meta.IsTrue(s.Status.Conditions, "Ready") })
	if slices.Contains(e.rt.CallLog(), "create dev/elsewhere") {
		t.Fatal("the agent created a silo placed on another host")
	}
}

func TestDeletingASiloRemovesItFromTheRuntime(t *testing.T) {
	e := setup(t)
	e.place(t, "tmp", "hv1", nil)
	e.wait(t, "tmp", func(s *v1.Silo) bool { return meta.IsTrue(s.Status.Conditions, "Ready") })
	if err := e.c.Delete(e.ctx, "Silo", "dev", "tmp"); err != nil {
		t.Fatal(err)
	}
	for {
		ids, _ := e.rt.List(e.ctx)
		if len(ids) == 0 {
			return
		}
		select {
		case <-e.ctx.Done():
			t.Fatalf("still in the runtime: %v", ids)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestCreateFailureIsReported(t *testing.T) {
	e := setup(t)
	e.rt.FailCreate["broken"] = errBoom
	e.place(t, "broken", "hv1", nil)
	s := e.wait(t, "broken", func(s *v1.Silo) bool { return s.Status.Phase == agent.PhaseFailed })
	if c := meta.FindCondition(s.Status.Conditions, "Ready"); c == nil || c.Reason != "CreateFailed" {
		t.Fatalf("conditions %+v", s.Status.Conditions)
	}
}

type boom struct{}

func (boom) Error() string { return "disk full" }

var errBoom = boom{}

// §0.7: a worker cut off from the control plane changes nothing, except for the silos that asked
// for it (onControlPlaneLoss: Stop), each after its own after. onHostLoss means nothing here.
func TestFencingWhenCutOff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	srv, _ := apiserver.New(store.NewMemory(0), clock.Real{})
	ts := httptest.NewServer(srv)
	t.Cleanup(func() { cancel(); ts.Close() })
	c := client.New(ts.URL)
	_ = c.Create(ctx, &v1.Namespace{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Namespace"}, ObjectMeta: meta.ObjectMeta{Name: "dev"}})
	rt := fake.New()
	rt.Handler = func(kri.ID, []string, []byte) (string, int) { return "", 0 }
	var mu sync.Mutex
	last := time.Now()
	contact := func() time.Time { mu.Lock(); defer mu.Unlock(); return last }
	// The real durations are 30s and up: scaled to milliseconds (after 2m → 600ms, 10m → 3s).
	scaled := func(s *v1.Silo) (bool, time.Duration) {
		stop, after := s.StopsOnControlPlaneLoss()
		return stop, after / 200
	}
	a := &agent.Agent{Client: c, HostName: "hv1", Runtimes: map[string]kri.Runtime{"cloud-hypervisor": rt}, Clock: clock.Real{},
		LastContact: contact, StopsOnLoss: scaled}
	agent.RunForTest(t, ctx, a)
	e := &env{c: c, rt: rt, ctx: ctx}
	avail := map[string]v1.Availability{
		"stops":    {OnControlPlaneLoss: v1.OnControlPlaneLossStop},               // after 2m
		"later":    {OnControlPlaneLoss: v1.OnControlPlaneLossStop, After: "10m"}, // after 10m
		"recreate": {OnHostLoss: v1.OnHostLossRecreate},                           // Continue
		"continue": {OnControlPlaneLoss: v1.OnControlPlaneLossContinue},
	}
	for name := range avail {
		e.place(t, name, "hv1", nil)
	}
	for name, av := range avail {
		for { // the agent writes status meanwhile: retry on conflicts
			var s v1.Silo
			_ = c.Get(ctx, "Silo", "dev", name, &s)
			s.Spec.Availability = av
			err := c.Update(ctx, &s)
			if err == nil {
				break
			}
			if !client.IsConflict(err) {
				t.Fatal(err)
			}
		}
	}
	for name := range avail {
		e.wait(t, name, func(s *v1.Silo) bool { return s.Status.Phase == "Running" })
	}
	state := func(name string) kri.State {
		var s v1.Silo
		_ = c.Get(ctx, "Silo", "dev", name, &s)
		st, _ := rt.Status(ctx, kri.ID{Namespace: "dev", Name: name, UID: s.UID})
		return st.State
	}
	stoppedAt := func(name string, within time.Duration) {
		t.Helper()
		start := time.Now()
		for state(name) != kri.Stopped {
			if time.Since(start) > within {
				t.Fatalf("%s wasn't stopped: %s", name, state(name))
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	// Cut off from now on (the last contact was at most a few seconds ago).
	mu.Lock()
	last = time.Now()
	mu.Unlock()
	cutAt := time.Now()
	stoppedAt("stops", 5*time.Second)
	if waited := time.Since(cutAt); waited < 600*time.Millisecond {
		t.Fatalf("stopped %s after the last contact: before its after (2m scaled to 600ms)", waited)
	}
	if got := state("later"); got != kri.Running {
		t.Fatalf("the silo with after: 10m was stopped with the one of 2m: %s", got)
	}
	stoppedAt("later", 6*time.Second)
	if waited := time.Since(cutAt); waited < 3*time.Second {
		t.Fatalf("after: 10m stopped %s after the last contact", waited)
	}
	time.Sleep(1500 * time.Millisecond) // well past both: the rest is untouched, the stopped stay stopped
	for _, name := range []string{"recreate", "continue"} {
		if got := state(name); got != kri.Running {
			t.Fatalf("%s (onControlPlaneLoss Continue) was touched while cut off: %s", name, got)
		}
	}
	for _, name := range []string{"stops", "later"} {
		if got := state(name); got != kri.Stopped {
			t.Fatalf("%s started again while cut off: %s", name, got)
		}
	}
	// Contact again: they run again (nothing started them elsewhere).
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				mu.Lock()
				last = time.Now()
				mu.Unlock()
			}
		}
	}()
	defer close(stop)
	deadline := time.Now().Add(10 * time.Second)
	for state("stops") != kri.Running || state("later") != kri.Running {
		if time.Now().After(deadline) {
			t.Fatalf("not started again after contact came back: %s %s", state("stops"), state("later"))
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Started again (its claim applied): the fence counts from the contact that came back, not an
	// older heartbeat, so it doesn't stop them again.
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if state("stops") != kri.Running || state("later") != kri.Running {
			t.Fatalf("stopped again right after the start: %s %s", state("stops"), state("later"))
		}
	}
}

// A new image (resolved by the control plane) or a reset puts the silo back onto its image:
// stopped first, reset by the runtime, started again, the image it runs recorded.
func TestImageChangeAndResetAreStopFirst(t *testing.T) {
	e := setup(t)
	e.place(t, "node", "hv1", &v1.Init{Steps: []v1.InitStep{{Name: "setup", Run: "true"}}})
	s := e.wait(t, "node", func(s *v1.Silo) bool {
		return meta.IsTrue(s.Status.Conditions, "Ready") && s.Status.Image != nil && s.Status.Image.Running == "ubuntu-24.04"
	})
	id := kri.ID{Namespace: "dev", Name: "node", UID: s.UID}
	// The user moves it to geth:v2, which the control plane resolves.
	e.edit(t, "node", func(s *v1.Silo) { s.Spec.VM = &v1.VMSource{Image: "geth:v2"} })
	for attempt := 0; ; attempt++ { // the agent writes the silo's status too (it saw the new spec)
		_ = e.c.Get(e.ctx, "Silo", "dev", "node", s)
		s.Status.Image = &v1.SiloImage{From: "geth:v2", Ref: "docker.io/ethereum/client-go:v1.15.0", Running: "ubuntu-24.04"}
		err := e.c.UpdateStatus(e.ctx, s)
		if err == nil {
			break
		}
		if !client.IsConflict(err) || attempt > 20 {
			t.Fatal(err)
		}
	}
	s = e.wait(t, "node", func(s *v1.Silo) bool {
		c := meta.FindCondition(s.Status.Conditions, "Ready")
		return s.Status.Image.Running == "docker.io/ethereum/client-go:v1.15.0" && c != nil && c.Status == meta.ConditionTrue && c.ObservedGeneration == s.Generation
	})
	if got := e.rt.Image(id); got != "docker.io/ethereum/client-go:v1.15.0" {
		t.Fatalf("the runtime has %q", got)
	}
	if len(s.Status.Init) != 1 || s.Status.Init[0].State != "Done" {
		t.Fatalf("init steps didn't run again on the fresh disk: %+v", s.Status.Init)
	}
	calls := strings.Join(e.rt.CallLog(), ",")
	if i, j := strings.LastIndex(calls, "stop dev/node"), strings.LastIndex(calls, "reset dev/node"); i < 0 || j < i {
		t.Fatalf("not stop-first: %s", calls)
	}
	// kvo reset: same image, a fresh copy.
	e.edit(t, "node", func(s *v1.Silo) { s.Spec.Reset = "2026-11-12T10:00:00Z" })
	e.wait(t, "node", func(s *v1.Silo) bool {
		return s.Status.Image.Reset == "2026-11-12T10:00:00Z" && meta.IsTrue(s.Status.Conditions, "Ready")
	})
	if n := strings.Count(strings.Join(e.rt.CallLog(), ","), "reset dev/node"); n != 2 {
		t.Fatalf("%d resets, want 2", n)
	}
	if got, ok := e.rt.Spec(id); !ok || got.Reset != "2026-11-12T10:00:00Z" {
		t.Fatalf("the runtime was reset for %q", got.Reset)
	}
}

// Only a new reset request wipes a silo (the owner's call): spec.reset put back to a value it
// already had applied, or emptied, resets nothing; a fresh value (what kvo reset sets) always does.
func TestOnlyANewResetRequestWipes(t *testing.T) {
	e := setup(t)
	e.place(t, "node", "hv1", nil)
	s := e.wait(t, "node", func(s *v1.Silo) bool { return meta.IsTrue(s.Status.Conditions, "Ready") && s.Status.Image != nil })
	id := kri.ID{Namespace: "dev", Name: "node", UID: s.UID}
	resets := func() int { return strings.Count(strings.Join(e.rt.CallLog(), ","), "reset dev/node") }
	resetTo := func(v string) {
		t.Helper()
		e.edit(t, "node", func(s *v1.Silo) { s.Spec.Reset = v })
		e.wait(t, "node", func(s *v1.Silo) bool { return s.Status.Image.Reset == v && meta.IsTrue(s.Status.Conditions, "Ready") })
	}
	stays := func(what string, v string, n int) {
		t.Helper()
		e.edit(t, "node", func(s *v1.Silo) { s.Spec.Reset = v })
		for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if got := resets(); got != n {
				t.Fatalf("%s: %d resets, want %d (%s)", what, got, n, strings.Join(e.rt.CallLog(), ","))
			}
		}
		if st, _ := e.rt.Status(e.ctx, id); st.State != kri.Running {
			t.Fatalf("%s: the silo is %s", what, st.State)
		}
	}
	resetTo("2026-12-01T10:00:00Z")
	if resets() != 1 {
		t.Fatalf("%d resets after the first kvo reset", resets())
	}
	stays("spec.reset emptied", "", 1)
	stays("spec.reset back to the value already applied", "2026-12-01T10:00:00Z", 1)
	resetTo("2026-12-01T11:00:00Z")
	if resets() != 2 {
		t.Fatalf("a new kvo reset: %d resets, want 2", resets())
	}
	stays("spec.reset back to an older applied value (an old manifest applied again)", "2026-12-01T10:00:00Z", 2)
	if err := e.c.Get(e.ctx, "Silo", "dev", "node", s); err != nil {
		t.Fatal(err)
	}
	if got := s.Status.Image.AppliedResets(); !slices.Equal(got, []string{"2026-12-01T10:00:00Z", "2026-12-01T11:00:00Z"}) {
		t.Fatalf("applied resets %v", got)
	}
	resetTo("2026-12-01T12:00:00Z")
	if resets() != 3 {
		t.Fatalf("a third kvo reset: %d resets, want 3", resets())
	}
}

// A readiness probe keeps the silo from being Ready until it passes.
func TestReadiness(t *testing.T) {
	e := setup(t)
	var mu sync.Mutex
	synced := false
	e.rt.Handler = func(_ kri.ID, cmd []string, _ []byte) (string, int) {
		mu.Lock()
		defer mu.Unlock()
		if strings.Join(cmd, " ") == "check-synced" && !synced {
			return "still syncing", 1
		}
		return "", 0
	}
	s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: "rpc", Namespace: "dev"},
		Spec: v1.SiloSpec{Runtime: "cloud-hypervisor", VM: &v1.VMSource{Image: "ubuntu-24.04"}, Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}},
			Probes: &v1.Probes{Readiness: &v1.Probe{Exec: &v1.ExecProbe{Command: []string{"check-synced"}}, Period: "50ms"}}}}
	if err := e.c.Create(e.ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Status.Host = "hv1"
	if err := e.c.UpdateStatus(e.ctx, s); err != nil {
		t.Fatal(err)
	}
	got := e.wait(t, "rpc", func(s *v1.Silo) bool {
		c := meta.FindCondition(s.Status.Conditions, "Ready")
		return c != nil && c.Reason == "NotReady"
	})
	if c := meta.FindCondition(got.Status.Conditions, "Ready"); !strings.Contains(c.Message, "still syncing") || got.Status.Phase != agent.PhaseRunning {
		t.Fatalf("not ready: %+v", got.Status)
	}
	mu.Lock()
	synced = true
	mu.Unlock()
	e.wait(t, "rpc", func(s *v1.Silo) bool { return meta.IsTrue(s.Status.Conditions, "Ready") })
}

// localClaim makes a local VolumeClaim and its Volume, Bound, its data placed on host (what the
// claims and local-volumes controllers would write).
func (e *env) localClaim(t *testing.T, claim, vol, host string) {
	t.Helper()
	cl := &v1.VolumeClaim{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "VolumeClaim"}, ObjectMeta: meta.ObjectMeta{Name: claim, Namespace: "dev"},
		Spec: v1.VolumeClaimSpec{Class: v1.VolumeLocal, Size: "1Gi"}}
	if err := e.c.Create(e.ctx, cl); err != nil {
		t.Fatal(err)
	}
	v := &v1.StorageVolume{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Volume"}, ObjectMeta: meta.ObjectMeta{Name: vol},
		Spec: v1.StorageVolumeSpec{Class: v1.VolumeLocal, Size: "1Gi", ClaimRef: &v1.ClaimRef{Namespace: "dev", Name: claim, UID: cl.UID}}}
	if err := e.c.Create(e.ctx, v); err != nil {
		t.Fatal(err)
	}
	v.Status = v1.StorageVolumeStatus{Phase: v1.VolumeBound, Host: host}
	if err := e.c.UpdateStatus(e.ctx, v); err != nil {
		t.Fatal(err)
	}
}

// An old copy whose silo the store has elsewhere goes, its own disk with it (the owner: assumed
// lost), whether it had a local volume or not; the local Volume's data stays on this host: it is
// the Volume's, never this cleanup's to delete.
func TestAnOldCopyGoesAndItsLocalVolumeStays(t *testing.T) {
	e := setup(t)
	e.localClaim(t, "db", "vol-db", "hv1")
	mk := func(name string, vols []v1.Volume) *v1.Silo {
		t.Helper()
		s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "dev"},
			Spec: v1.SiloSpec{Runtime: "cloud-hypervisor", VM: &v1.VMSource{Image: "ubuntu-24.04"}, Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}}, Volumes: vols}}
		if err := e.c.Create(e.ctx, s); err != nil {
			t.Fatal(err)
		}
		s.Status.Host, s.Status.Phase = "hv1", "Scheduled"
		if err := e.c.UpdateStatus(e.ctx, s); err != nil {
			t.Fatal(err)
		}
		return e.wait(t, name, func(s *v1.Silo) bool { return meta.IsTrue(s.Status.Conditions, "Ready") })
	}
	keep := mk("keep", []v1.Volume{{Name: "db", Claim: "db", MountPath: "/var/lib/db"}})
	plain := mk("plain", nil)
	if sp, ok := e.rt.Spec(kri.ID{Namespace: "dev", Name: "keep", UID: keep.UID}); !ok || len(sp.Volumes) != 1 || sp.Volumes[0].ID != "vol-db" {
		t.Fatalf("the silo's local volume wasn't its Volume's: %+v", sp.Volumes)
	}
	for _, s := range []*v1.Silo{keep, plain} {
		s.Status.Host = "hv2" // recreated elsewhere, as the control plane would after losing hv1
		if err := e.c.UpdateStatus(e.ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	has := func(name string) bool {
		ids, _ := e.rt.List(e.ctx)
		return slices.ContainsFunc(ids, func(id kri.ID) bool { return id.Name == name })
	}
	deadline := time.After(10 * time.Second)
	for has("plain") || has("keep") {
		select {
		case <-deadline:
			t.Fatalf("old copies stayed: %v", e.rt.CallLog())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if held, _ := e.rt.ListLocalVolumes(e.ctx); !slices.Equal(held, []string{"vol-db"}) {
		t.Fatalf("local Volumes held %v: the Volume's data went with the copy", held)
	}
}

// Found on the metal machine after a reboot: the agent started a microVM while its runtime was
// still installing (its storage not up yet); the start failed and the silo stayed failed.
func TestNothingStartsBeforeItsRuntimeIsReady(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	srv, _ := apiserver.New(store.NewMemory(0), clock.Real{})
	ts := httptest.NewServer(srv)
	defer func() { cancel(); ts.Close() }() // the agent's watch ends first, or Close waits for it
	c := client.New(ts.URL)
	_ = c.Create(ctx, &v1.Namespace{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Namespace"}, ObjectMeta: meta.ObjectMeta{Name: "dev"}})
	rt := fake.New()
	var ready atomic.Bool
	a := &agent.Agent{Client: c, HostName: "hv1", Runtimes: map[string]kri.Runtime{"cloud-hypervisor": rt}, Clock: clock.Real{},
		RuntimeReady: func(name string) bool { return name == "cloud-hypervisor" && ready.Load() }}
	agent.RunForTest(t, ctx, a)
	e := &env{c: c, rt: rt, ctx: ctx}
	e.place(t, "web", "hv1", nil)
	time.Sleep(500 * time.Millisecond)
	var s v1.Silo
	if err := c.Get(ctx, "Silo", "dev", "web", &s); err != nil || s.Status.Phase != "Scheduled" {
		t.Fatalf("the agent went ahead before the runtime was ready: %+v %v", s.Status, err)
	}
	ready.Store(true)
	e.wait(t, "web", func(s *v1.Silo) bool { return meta.IsTrue(s.Status.Conditions, "Ready") })
}

// failing is the fake runtime with a machine that can fail: Status says Failed until the next
// Start (a VMM that exited, a unit that failed).
type failing struct {
	*fake.Runtime
	failed  atomic.Bool // Status: Failed until the next Start
	stopped atomic.Bool // Status: Stopped until the next Start (a host just rebooted)
	starts  atomic.Int32
}

func (f *failing) Status(ctx context.Context, id kri.ID) (kri.Status, error) {
	if f.failed.Load() {
		return kri.Status{State: kri.Failed, Message: "the VMM exited"}, nil
	}
	if f.stopped.Load() {
		return kri.Status{State: kri.Stopped}, nil
	}
	return f.Runtime.Status(ctx, id)
}

func (f *failing) Start(ctx context.Context, id kri.ID) error {
	f.starts.Add(1)
	f.failed.Store(false)
	f.stopped.Store(false)
	return f.Runtime.Start(ctx, id)
}

// Found on the metal machine: a microVM whose unit failed was never started again.
func TestAFailedSiloIsStartedAgainWithBackoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv, _ := apiserver.New(store.NewMemory(0), clock.Real{})
	ts := httptest.NewServer(srv)
	defer func() { cancel(); ts.Close() }() // the agent's watch ends first, or Close waits for it
	c := client.New(ts.URL)
	_ = c.Create(ctx, &v1.Namespace{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Namespace"}, ObjectMeta: meta.ObjectMeta{Name: "dev"}})
	rt := &failing{Runtime: fake.New()}
	a := &agent.Agent{Client: c, HostName: "hv1", Runtimes: map[string]kri.Runtime{"cloud-hypervisor": rt}, Clock: clock.Real{}}
	agent.RunForTest(t, ctx, a)
	e := &env{c: c, rt: rt.Runtime, ctx: ctx}
	e.place(t, "web", "hv1", nil)
	e.wait(t, "web", func(s *v1.Silo) bool { return meta.IsTrue(s.Status.Conditions, "Ready") })
	before := rt.starts.Load()
	rt.failed.Store(true)
	poke := func() { // a spec change wakes the agent for the silo
		var s v1.Silo
		if err := c.Get(ctx, "Silo", "dev", "web", &s); err == nil {
			if s.Labels == nil {
				s.Labels = map[string]string{}
			}
			s.Labels["poke"] = strconv.FormatInt(time.Now().UnixNano(), 36)
			_ = c.Update(ctx, &s)
		}
	}
	poke()
	e.wait(t, "web", func(s *v1.Silo) bool {
		return s.Status.Restarts != nil && s.Status.Restarts.Count == 1 && s.Status.Phase == agent.PhaseRunning
	})
	if rt.starts.Load() != before+1 {
		t.Fatalf("starts %d → %d, want one more", before, rt.starts.Load())
	}
	// A second failure right away waits for the backoff (10s) before the next start.
	rt.failed.Store(true)
	poke()
	e.wait(t, "web", func(s *v1.Silo) bool {
		c := meta.FindCondition(s.Status.Conditions, "Ready")
		return s.Status.Phase == agent.PhaseFailed && c != nil && strings.Contains(c.Message, "starting it again in")
	})
	if rt.starts.Load() != before+1 {
		t.Errorf("restarted again inside the backoff: starts %d", rt.starts.Load())
	}
}

// Found on the metal machine: right after a reboot the API said Running, from before, while
// nothing ran and the agent was still installing its runtimes.
func TestAfterARebootTheStatusSaysWhatIsTrue(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	srv, _ := apiserver.New(store.NewMemory(0), clock.Real{})
	ts := httptest.NewServer(srv)
	defer func() { cancel(); ts.Close() }()
	c := client.New(ts.URL)
	_ = c.Create(ctx, &v1.Namespace{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Namespace"}, ObjectMeta: meta.ObjectMeta{Name: "dev"}})
	rt := fake.New()
	actx, stop := context.WithCancel(ctx)
	a := &agent.Agent{Client: c, HostName: "hv1", Runtimes: map[string]kri.Runtime{"cloud-hypervisor": rt}, Clock: clock.Real{}}
	agent.RunForTest(t, actx, a)
	e := &env{c: c, rt: rt, ctx: ctx}
	e.place(t, "web", "hv1", nil)
	e.wait(t, "web", func(s *v1.Silo) bool { return s.Status.Phase == agent.PhaseRunning })
	stop() // the host goes down; it comes back with nothing running, its runtime installing
	time.Sleep(100 * time.Millisecond)
	down := &failing{Runtime: rt}
	down.stopped.Store(true)
	var ready atomic.Bool
	b := &agent.Agent{Client: c, HostName: "hv1", Runtimes: map[string]kri.Runtime{"cloud-hypervisor": down}, Clock: clock.Real{},
		RuntimeReady: func(string) bool { return ready.Load() }}
	agent.RunForTest(t, ctx, b)
	s := e.wait(t, "web", func(s *v1.Silo) bool { return s.Status.Phase == agent.PhaseStarting })
	if cd := meta.FindCondition(s.Status.Conditions, "Ready"); cd == nil || cd.Reason != "NotRunning" || !strings.Contains(cd.Message, "runtime cloud-hypervisor is installed") {
		t.Fatalf("the reason: %+v", cd)
	}
	ready.Store(true)
	e.wait(t, "web", func(s *v1.Silo) bool { return s.Status.Phase == agent.PhaseRunning })
}
