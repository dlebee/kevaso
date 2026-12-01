package integration

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/cli/kvo"
	"kevaso.com/core/internal/moves"
)

// A silo chooses its worker by labels (placement.hostSelector), on a real control plane: it waits
// while no worker matches and says what each lacks; labelling a worker (kvo label host) places
// it; MOVABLE says which workers it can go to; a move to a worker that doesn't match is refused;
// and labels changing afterwards never move it.
func TestHostSelector(t *testing.T) {
	r := newModelRig(t) // workers ext-1, lb-1, lan-1, labelled site=cloud, lb, lan
	label := func(host string, args ...string) {
		t.Helper()
		set, remove, err := kvo.ParseLabels(args)
		if err != nil {
			t.Fatal(err)
		}
		k, _ := v1.Lookup("Host")
		if err := kvo.Label(r.ctx, r.admin, k, "", host, set, remove, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	}
	spec := func(sel map[string]string) v1.SiloSpec {
		return v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "docker.io/library/nginx:1.27"},
			Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "256Mi"}}, Placement: v1.Placement{HostSelector: sel},
			Availability: v1.Availability{OnHostLoss: v1.OnHostLossRecreate}}
	}
	if err := r.admin.Create(r.ctx, &v1.Silo{TypeMeta: tm("Silo"), ObjectMeta: meta.ObjectMeta{Name: "train", Namespace: "shop"},
		Spec: spec(map[string]string{"gpu": "true"})}); err != nil {
		t.Fatal(err)
	}
	const waiting = "no worker has the labels its hostSelector asks for (gpu=true): ext-1 lacks gpu=true; lan-1 lacks gpu=true; lb-1 lacks gpu=true. " +
		"Label a worker (kvo label host HOST gpu=true) or change spec.placement.hostSelector: it goes ahead once one matches"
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
	const refused = "ext-1 can't take it: hostSelector: lacks gpu=true: label it (kvo label host ext-1 gpu=true) or change the silo's spec.placement.hostSelector"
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

	// kevaso.com/zone is a label like the others for a selector, kept from the host's zone: a
	// silo asking for zone b waits, says the zone follows the host, and lands once lb-1 is in b.
	if err := r.admin.Create(r.ctx, &v1.Silo{TypeMeta: tm("Silo"), ObjectMeta: meta.ObjectMeta{Name: "zoned", Namespace: "shop"},
		Spec: spec(map[string]string{v1.LabelZone: "b"})}); err != nil {
		t.Fatal(err)
	}
	const zoneWaiting = "no worker has the labels its hostSelector asks for (kevaso.com/zone=b): ext-1 lacks kevaso.com/zone=b; lan-1 lacks kevaso.com/zone=b; lb-1 lacks kevaso.com/zone=b. " +
		"kevaso.com/zone=b follow the host itself (kvoadm sets its region and zone: kvoadm worker install --region, --zone) or change spec.placement.hostSelector: it goes ahead once one matches"
	r.eventually("zoned waits for a worker in zone b", func() (bool, string) {
		c := meta.FindCondition(r.silo("zoned").Status.Conditions, "Scheduled")
		return c != nil && c.Message == zoneWaiting, fmt.Sprintf("%+v", c)
	})
	// A read, the change, a write: again on a conflict, as a client does (the rig's heartbeats
	// write every Host's status every 200ms, so the version read can be gone by the write).
	for try := 0; ; try++ {
		var lb v1.Host
		if err := r.admin.Get(r.ctx, "Host", "", "lb-1", &lb); err != nil {
			t.Fatal(err)
		}
		lb.Spec.Zone = "b"
		err := r.admin.Update(r.ctx, &lb)
		if err == nil {
			break
		}
		if !client.IsConflict(err) || try >= 9 {
			t.Fatal(err)
		}
	}
	if s := r.running("zoned", "10.90.0.7"); s.Status.Host != "lb-1" {
		t.Fatalf("zoned placed on %s, want lb-1, the only worker in zone b", s.Status.Host)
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
