package kvoadm

import (
	"strings"
	"testing"
)

// kvoadm worker install --label (parsed as the old host add was): checked like kvo label, a kevaso.com/ key refused (Kevaso keeps those
// from the host: its name, --region, --zone).
func TestHostAddLabelIsChecked(t *testing.T) {
	add := func(label string) (HostAddOptions, error) {
		return parseHostAdd([]string{"root@10.0.0.9", "--ssh-key", "k", "--kevasod", "b", "--install", "worker", "--label", label})
	}
	if _, err := add("gpu="); err == nil || !strings.Contains(err.Error(), `--label: gpu has the value ""`) {
		t.Fatalf("an empty value: %v", err)
	}
	if _, err := add("kevaso.com/zone=b"); err == nil || !strings.Contains(err.Error(), "--label kevaso.com/zone: kevaso.com/ labels are Kevaso's own") {
		t.Fatalf("a kevaso.com/ key: %v", err)
	}
	o, err := add("gpu=true")
	if err != nil || o.Labels["gpu"] != "true" {
		t.Fatalf("%v %v", o.Labels, err)
	}
}

// What moved to kvo is gone from kvoadm: ingress is kvo ingress; a host's labels are kvo label
// (kvoadm kvo label host … from the folder).
func TestMovedToKvo(t *testing.T) {
	var out, errb strings.Builder
	if code := Run(t.Context(), []string{"ingress", "install"}, strings.NewReader(""), &out, &errb); code != 2 || !strings.HasPrefix(errb.String(), "usage:") || strings.Contains(errb.String(), "ingress") {
		t.Fatalf("kvoadm ingress install: exit %d\n%s", code, errb.String())
	}
	errb.Reset()
	if code := Run(t.Context(), []string{"host", "label", "hv1", "disk=ssd"}, strings.NewReader(""), &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "kvoadm kvo label host NAME KEY=VALUE") {
		t.Fatalf("kvoadm host label: exit %d\n%s", code, errb.String())
	}
	if strings.Contains(usage, "host label") || strings.Contains(usage, "ingress") {
		t.Fatalf("kvoadm's usage still names a moved command:\n%s", usage)
	}
}
