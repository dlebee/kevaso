package restore

import (
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// On the lab, kvoadm restore status said "hosts that have not reported: w1" for a host that had
// been wiped, and nothing about ending that: the account names the command.
func TestAccountSaysHowAnUnreportedHostIsSettled(t *testing.T) {
	a := Account(openGate(), []*v1.Host{holding("hv1")}, nil)
	if !strings.Contains(a, "hosts that have not reported: hv2") || !strings.Contains(a, "kvoadm host confirm-off NAME") {
		t.Fatalf("account:\n%s", a)
	}
	if a := Account(openGate(), []*v1.Host{holding("hv1"), holding("hv2")}, nil); strings.Contains(a, "confirm-off") {
		t.Fatalf("every host reported, yet:\n%s", a)
	}
}
