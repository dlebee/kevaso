package integration

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/internal/moves"
)

// A silo chooses its worker by labels (placement.hostSelector), on a real control plane: it waits
// while no worker matches and says what each lacks; labelling a worker (kvoadm host label) places
// it; MOVABLE says which workers it can go to; a move to a worker that doesn't match is refused;
// and labels changing afterwards never move it.
func TestHostSelector(t *testing.T) {
	r := newModelRig(t) // workers ext-1, lb-1, lan-1, labelled site=cloud, lb, lan
	label := func(host string, args ...string) {
		t.Helper()
		set, remove, err := kvoadm.ParseHostLabels(args)
		if err != nil {
			t.Fatal(err)
		}
		if err := kvoadm.EditHostLabels(r.ctx, r.admin, host, set, remove, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	}
	spec := func(sel map[string]string) v1.SiloSpec {
		return v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "docker.io/library/nginx:1.27"},
			Resources: v1.Resources{CPU: 1, Memory: "256Mi"}, Placement: v1.Placement{HostSelector: sel},
			Availability: v1.Availability{OnHostLoss: v1.OnHostLossRecreate}}
	}
	if err := r.admin.Create(r.ctx, &v1.Silo{TypeMeta: tm("Silo"), ObjectMeta: meta.ObjectMeta{Name: "train", Namespace: "shop"},
		Spec: spec(map[string]string{"gpu": "true"})}); err != nil {
		t.Fatal(err)
	}
	const waiting = "no worker has the labels its hostSelector asks for (gpu=true): ext-1 lacks gpu=true; lan-1 lacks gpu=true; lb-1 lacks gpu=true. " +
		"Label a worker (kvoadm host label HOST gpu=true) or change spec.placement.hostSelector: it goes ahead once one matches"
	r.eventually("train waits, and says why", func() (bool, string) {
		s := r.silo("train")
		c := meta.FindCondition(s.Status.Conditions, "Scheduled")
		return c != nil && c.Status == meta.ConditionFalse && c.Reason == "Unschedulable" && c.Message == waiting && s.Status.Phase == "Pending" && s.Status.Host == "",
			fmt.Sprintf("%s %+v", s.Status.Phase, s.Status.Conditions)
	})

	label("lan-1", "gpu=true")
	s := r.running("train", "10.90.0.5")
	if s.Status.Host != "lan-1" {
		t.Fatalf("placed on %s, want lan-1, the only worker labelled gpu=true", s.Status.Host)
	}
	r.eventually("MOVABLE names the selector", func() (bool, string) {
		m := r.silo("train").Status.Movable
		return strings.HasPrefix(m, "yes: workers labelled gpu=true"), m
	})

	move := func(to string) error {
		var out v1.Silo
		return r.admin.Call(r.ctx, http.MethodPost, "/apis/kevaso/v1/namespaces/shop/silos/train/move", moves.Request{To: to, Recreate: true}, &out)
	}
	const refused = "ext-1 can't take it: hostSelector: lacks gpu=true: label it (kvoadm host label ext-1 gpu=true) or change the silo's spec.placement.hostSelector"
	if err := move("ext-1"); err == nil || !strings.Contains(err.Error(), refused) {
		t.Fatalf("a move to a worker that doesn't match: %v\nwant %s", err, refused)
	}
	if h := r.silo("train").Status.Host; h != "lan-1" {
		t.Fatalf("the refused move moved it to %s", h)
	}

	// Its worker loses the label, and another gains it: it stays (labels count at the next
	// placement), and a second silo with the same selector goes to the other one.
	label("lan-1", "gpu-")
	label("ext-1", "gpu=true")
	if err := r.admin.Create(r.ctx, &v1.Silo{TypeMeta: tm("Silo"), ObjectMeta: meta.ObjectMeta{Name: "train-2", Namespace: "shop"},
		Spec: spec(map[string]string{"gpu": "true"})}); err != nil {
		t.Fatal(err)
	}
	if s := r.running("train-2", "10.90.0.6"); s.Status.Host != "ext-1" {
		t.Fatalf("train-2 placed on %s, want ext-1", s.Status.Host)
	}
	if s := r.silo("train"); s.Status.Host != "lan-1" || s.Status.Phase != "Running" {
		t.Fatalf("train moved when its worker's labels changed: on %s, %s", s.Status.Host, s.Status.Phase)
	}

	// A selector that can't be one is refused when written, on a silo and on a set's template.
	err := r.admin.Create(r.ctx, &v1.Silo{TypeMeta: tm("Silo"), ObjectMeta: meta.ObjectMeta{Name: "bad", Namespace: "shop"}, Spec: spec(map[string]string{"gpu": ""})})
	if err == nil || !strings.Contains(err.Error(), `placement.hostSelector: gpu has the value ""`) {
		t.Fatalf("an empty value in a silo's selector: %v", err)
	}
	err = r.admin.Create(r.ctx, &v1.SiloSet{TypeMeta: tm("SiloSet"), ObjectMeta: meta.ObjectMeta{Name: "bad", Namespace: "shop"},
		Spec: v1.SiloSetSpec{Instances: 1, Template: v1.SiloTemplate{SiloSpec: spec(map[string]string{"a b": "x"})}}})
	if err == nil || !strings.Contains(err.Error(), `template.placement.hostSelector: key "a b"`) {
		t.Fatalf("a bad key in a set's template: %v", err)
	}
}
