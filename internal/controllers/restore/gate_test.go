package restore

import (
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

func openGate() *v1.RestoreGate {
	return &v1.RestoreGate{Spec: v1.RestoreGateSpec{History: "h2", NoHostsAdded: true, Required: []string{"hv1", "hv2"}}}
}

func holding(name string) *v1.Host {
	return &v1.Host{ObjectMeta: meta.ObjectMeta{Name: name}, Spec: v1.HostSpec{Components: v1.HostComponents{Worker: &v1.WorkerSpec{}}},
		Status: v1.HostStatus{Copies: &v1.HostCopies{History: "h2", Reported: true}}}
}

// The account is the hosts the restored history is waiting to hear from: every host the restored
// store had and every host said to have joined since, less those that reported in this history,
// those confirmed off, and hosts with no worker (they hold nothing).
func TestTheAccountIsTheHostsNotBackYet(t *testing.T) {
	g := openGate()
	g.Spec.HostsAdded, g.Spec.NoHostsAdded = []string{"hv3"}, false
	cp := &v1.Host{ObjectMeta: meta.ObjectMeta{Name: "hv1"}, Spec: v1.HostSpec{Components: v1.HostComponents{ControlPlane: &v1.ControlPlaneSpec{}}}}
	if got := Unreported(g, []*v1.Host{cp}); strings.Join(got, ",") != "hv2,hv3" {
		t.Fatalf("unreported: %v", got)
	}
	g.Spec.ConfirmedOff = []string{"hv3"}
	if got := Unreported(g, []*v1.Host{cp, holding("hv2")}); len(got) != 0 {
		t.Fatalf("unreported: %v", got)
	}
}

// On the lab, kvoadm restore status said "hosts that have not reported: w1" for a host that had
// been wiped, and nothing about ending that: the account names the command.
func TestAccountSaysHowAnUnreportedHostIsAccounted(t *testing.T) {
	a := Account(openGate(), []*v1.Host{holding("hv1")})
	if !strings.Contains(a, "hosts that have not reported: hv2") || !strings.Contains(a, "kvoadm host confirm-off NAME") {
		t.Fatalf("account:\n%s", a)
	}
	if a := Account(openGate(), []*v1.Host{holding("hv1"), holding("hv2")}); strings.Contains(a, "confirm-off") || strings.Contains(a, "settle") {
		t.Fatalf("every host reported, yet:\n%s", a)
	}
}
