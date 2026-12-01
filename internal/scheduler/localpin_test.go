package scheduler

import (
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// A local claim's Volume pins every silo using it to the host its data is on (it never moves): no
// data made yet, any host; made, only that one; a claim not bound yet, or data on a host that is
// gone, or two volumes on two hosts, and the silo waits.
func TestALocalVolumePinsItsSilos(t *testing.T) {
	where := map[string][2]string{ // claim → host, wait
		"fresh":   {"", ""},
		"onB":     {"b", ""},
		"onA":     {"a", ""},
		"onGone":  {"z", ""},
		"unbound": {"", "claim unbound isn't bound yet"},
	}
	env := Env{LocalVolume: func(ns, claim string) (string, string) {
		if ns != "dev" {
			t.Fatalf("namespace %s", ns)
		}
		w := where[claim]
		return w[0], w[1]
	}}
	using := func(claims ...string) *v1.Silo {
		s := silo("db")
		for _, c := range claims {
			s.Spec.Volumes = append(s.Spec.Volumes, v1.Volume{Name: c, Claim: c, Class: v1.VolumeLocal, MountPath: "/" + c})
		}
		return s
	}
	hs := hosts(host("a"), host("b"), host("c", mem("64Gi")))
	for _, c := range []struct {
		name   string
		silo   *v1.Silo
		host   string
		reason string
	}{
		{"no data made: the best host", using("fresh"), "c", ""},
		{"data on b", using("fresh", "onB"), "b", ""},
		{"not bound yet", using("unbound"), "", "isn't bound yet"},
		{"on a gone host", using("onGone"), "", "on z, which isn't a host now"},
		{"on two hosts", using("onA", "onB"), "", "on two hosts"},
	} {
		d, err := ScheduleIn(c.silo, hs, nil, env)
		if err != nil {
			t.Fatal(err)
		}
		if d.Host != c.host || !strings.Contains(d.Message(), c.reason) {
			t.Errorf("%s: %q %q, want %q %q", c.name, d.Host, d.Message(), c.host, c.reason)
		}
	}
	d, _ := ScheduleIn(using("onB"), hosts(host("a"), host("b", notReady())), nil, env)
	if d.Host != "" || !strings.Contains(d.Excluded["a"], "data is on b") {
		t.Fatalf("its host not Ready: %q %v", d.Host, d.Excluded)
	}
}
