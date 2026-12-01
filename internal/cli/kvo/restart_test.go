package kvo

import (
	"bytes"
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// kvo restart silo sets spec.restart (its host does the rest); a SiloSet needs --rolling; a silo
// that is moving is refused (409, Moving) until it has landed, without kvo retrying it as a
// version conflict.
func TestKvoRestart(t *testing.T) {
	r := newRoleRig(t)
	for _, o := range []meta.Object{
		&v1.Namespace{TypeMeta: tmOf("Namespace"), ObjectMeta: meta.ObjectMeta{Name: "dev"}},
		&v1.Silo{TypeMeta: tmOf("Silo"), ObjectMeta: meta.ObjectMeta{Name: "web", Namespace: "dev"},
			Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "nginx"}}},
		&v1.SiloSet{TypeMeta: tmOf("SiloSet"), ObjectMeta: meta.ObjectMeta{Name: "pool", Namespace: "dev"},
			Spec: v1.SiloSetSpec{Instances: 2, Template: v1.SiloTemplate{SiloSpec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "nginx"}}}}},
	} {
		if err := r.admin.Create(r.ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := restart(r.ctx, r.admin, opts{args: args, namespace: "dev"}, &out)
		return out.String(), err
	}
	if out, err := run("silo", "web"); err != nil || !strings.Contains(out, "silo/web: restarting") {
		t.Fatalf("restart silo: %q %v", out, err)
	}
	var s v1.Silo
	_ = r.admin.Get(r.ctx, "Silo", "dev", "web", &s)
	if s.Spec.Restart == "" || !s.RestartDue() {
		t.Fatalf("spec.restart %q, due %v", s.Spec.Restart, s.RestartDue())
	}
	if _, err := run("siloset", "pool"); err == nil || !strings.Contains(err.Error(), "say --rolling") {
		t.Fatalf("restart siloset without --rolling: %v", err)
	}
	o := opts{args: []string{"siloset", "pool"}, namespace: "dev"}
	o.sets.rolling = true
	var out bytes.Buffer
	if err := restart(r.ctx, r.admin, o, &out); err != nil || !strings.Contains(out.String(), "restarting every instance where it is, 1 at a time") {
		t.Fatalf("restart siloset --rolling: %q %v", out.String(), err)
	}
	var set v1.SiloSet
	_ = r.admin.Get(r.ctx, "SiloSet", "dev", "pool", &set)
	if set.Spec.Restart == "" {
		t.Fatal("the set has no restart stamp")
	}

	// Moving: refused, and said why.
	s.Status.Host, s.Status.MovingFrom = "w2", "w1"
	if err := r.admin.UpdateStatus(r.ctx, &s); err != nil {
		t.Fatal(err)
	}
	_, err := run("silo", "web")
	if err == nil || !strings.Contains(err.Error(), "Moving (409): silo dev/web is moving (from w1, onto w2): a restart waits until it has landed") {
		t.Fatalf("restart while moving: %v", err)
	}
}
