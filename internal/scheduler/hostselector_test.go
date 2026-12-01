package scheduler

import (
	"testing"

	v1 "kevaso.com/core/api/v1"
)

func selectors(kv ...string) siloOpt {
	return func(s *v1.Silo) {
		s.Spec.Placement.HostSelector = map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			s.Spec.Placement.HostSelector[kv[i]] = kv[i+1]
		}
	}
}

// A hostSelector is exact and every label must match; what a silo says when no host does names
// the selector, what each host lacks, and how to fix it.
func TestHostSelector(t *testing.T) {
	const fix = ". Label a worker (kvo label host HOST disk=ssd gpu=true) or change spec.placement.hostSelector: it goes ahead once one matches"
	for _, tc := range []struct {
		name    string
		silo    *v1.Silo
		hosts   []*v1.Host
		placed  []*v1.Silo
		want    string // the host
		message string // or the whole message
	}{
		{name: "every label must match", silo: silo("a", selectors("gpu", "true", "disk", "ssd")),
			hosts: hosts(host("hv1", labels("gpu", "true")), host("hv2", labels("gpu", "true", "disk", "ssd", "rack", "b"))), want: "hv2"},
		{name: "the value must be the same", silo: silo("a", selector("gpu", "true")),
			hosts: hosts(host("hv1", labels("gpu", "false")), host("hv2", labels("gpu", "true"))), want: "hv2"},
		{name: "among matching hosts the usual order holds", silo: silo("a", selector("gpu", "true")),
			hosts: hosts(host("hv2", labels("gpu", "true")), host("hv1", labels("gpu", "true")), host("hv0")), want: "hv1"},
		{name: "an empty selector is no selector", silo: silo("a", selectors()), hosts: hosts(host("hv1")), want: "hv1"},
		{name: "no worker matches: what each lacks, and the fix", silo: silo("a", selectors("gpu", "true", "disk", "ssd")),
			hosts:   hosts(host("hv1", labels("disk", "ssd")), host("hv2", labels("disk", "hdd", "gpu", "true")), host("hv3")),
			message: "no worker has the labels its hostSelector asks for (disk=ssd, gpu=true): hv1 lacks gpu=true; hv2 has disk=hdd, not ssd; hv3 lacks disk=ssd and lacks gpu=true" + fix},
		{name: "another reason on some host: each host's own reason", silo: silo("a", selector("gpu", "true")),
			hosts:   hosts(host("hv1"), host("hv2", labels("gpu", "true"), notReady())),
			message: "no host fits (hv1: hostSelector: lacks gpu=true; hv2: host not Ready)"},
		{name: "a matching host that is full isn't traded for one that doesn't match", silo: silo("big", selector("gpu", "true"), size(2, "12Gi")),
			hosts: hosts(host("hv1", labels("gpu", "true")), host("hv2")), placed: placed(silo("x", on("hv1"), size(1, "8Gi"))),
			message: "no host fits (hv1: not enough memory (needs 12Gi; 8Gi of 16Gi free); hv2: hostSelector: lacks gpu=true)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := Schedule(tc.silo, tc.hosts, tc.placed)
			if err != nil {
				t.Fatal(err)
			}
			if d.Host != tc.want {
				t.Fatalf("host %q, want %q (%s)", d.Host, tc.want, d.Message())
			}
			if tc.want == "" && d.Message() != tc.message {
				t.Fatalf("message:\n got %s\nwant %s", d.Message(), tc.message)
			}
		})
	}
}

// A move to a host the selector rules out is refused, with the label that would let it in; a
// lost host's silo goes only to a host that matches (a failover is a placement).
func TestHostSelectorOnAMove(t *testing.T) {
	s := silo("a", selectors("gpu", "true", "disk", "ssd"), on("hv1"))
	hv1 := host("hv1", labels("gpu", "true", "disk", "ssd"))
	hv2 := host("hv2", labels("disk", "hdd"))
	hv3 := host("hv3", labels("gpu", "true", "disk", "ssd"))
	all := hosts(hv1, hv2, hv3)
	why, err := MoveTo(s, hv2, all, placed(s), Env{})
	const want = "hostSelector: has disk=hdd, not ssd and lacks gpu=true: label it (kvo label host hv2 disk=ssd gpu=true) or change the silo's spec.placement.hostSelector"
	if err != nil || why != want {
		t.Fatalf("move to hv2:\n got %q (%v)\nwant %q", why, err, want)
	}
	if why, err := MoveTo(s, hv3, all, placed(s), Env{}); err != nil || why != "" {
		t.Fatalf("move to hv3 refused: %q (%v)", why, err)
	}
	m, err := CanMove(s, all, placed(s), Env{})
	if err != nil || len(m.To) != 1 || m.To[0] != "hv3" || m.Excluded["hv2"] != "hostSelector: has disk=hdd, not ssd and lacks gpu=true" {
		t.Fatalf("can move: %+v (%v)", m, err)
	}
	// hv1 is lost: the silo is placed again, among the others.
	lost := silo("a", selectors("gpu", "true", "disk", "ssd"))
	if d, _ := Schedule(lost, hosts(host("hv1", labels("gpu", "true", "disk", "ssd"), notReady()), hv2, hv3), nil); d.Host != "hv3" {
		t.Fatalf("failover went to %q (%s)", d.Host, d.Message())
	}
	if d, _ := Schedule(lost, hosts(host("hv1", labels("gpu", "true", "disk", "ssd"), notReady()), hv2), nil); d.Host != "" {
		t.Fatalf("failover went to %q, which doesn't match", d.Host)
	}
}

// status.movable (MOVABLE, Can move) says which workers a selector leaves.
func TestMovableShowsTheSelector(t *testing.T) {
	for _, tc := range []struct {
		name, data, want string
		silo             *v1.Silo
	}{
		{name: "no selector", silo: silo("a", on("hv1")), data: "Anywhere", want: "yes: any worker"},
		{name: "a selector", silo: silo("a", on("hv1"), selectors("gpu", "true", "disk", "ssd")), data: "Anywhere",
			want: "yes: workers labelled disk=ssd, gpu=true"},
		{name: "a selector, a fresh copy", silo: silo("a", on("hv1"), selector("gpu", "true")), data: "Recreate",
			want: "yes: workers labelled gpu=true, without its data (onHostLoss: Recreate)"},
		{name: "a selector, its volumes in a region", silo: silo("a", on("hv1"), selector("gpu", "true")), data: "Region (us-ord)",
			want: "yes: within region us-ord (its volumes), workers labelled gpu=true"},
		{name: "pinned says pinned", silo: silo("a", on("hv1"), selector("gpu", "true")), data: "Pinned (hv1)",
			want: "no: pinned to hv1 (its disks stay there)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Movable(tc.silo, Env{}, tc.data); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
