package kvoadm

import (
	"bytes"
	"context"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/store"
)

func TestParseHostLabels(t *testing.T) {
	set, remove, err := ParseHostLabels([]string{"gpu=true", "site=lan-1", "old-", "kevaso.com/x-"})
	if err != nil || !reflect.DeepEqual(set, map[string]string{"gpu": "true", "site": "lan-1"}) || !reflect.DeepEqual(remove, []string{"old", "kevaso.com/x"}) {
		t.Fatalf("%v %v %v", set, remove, err)
	}
	for args, want := range map[string]string{
		"gpu":           "want KEY=VALUE to set a label, or KEY- to remove one",
		"-":             "want KEY=VALUE",
		"gpu=":          `gpu has the value ""`,
		"=true":         `key ""`,
		"a=b=c":         `a has the value "b=c"`,
		"gpu=true gpu-": "label gpu is both set and removed",
	} {
		if _, _, err := ParseHostLabels(strings.Fields(args)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", args, err, want)
		}
	}
}

func TestHostAddLabelIsChecked(t *testing.T) {
	if _, err := parseHostAdd([]string{"root@10.0.0.9", "--ssh-key", "k", "--kevasod", "b", "--install", "worker", "--label", "gpu="}); err == nil || !strings.Contains(err.Error(), `--label: gpu has the value ""`) {
		t.Fatalf("an empty value: %v", err)
	}
	o, err := parseHostAdd([]string{"root@10.0.0.9", "--ssh-key", "k", "--kevasod", "b", "--install", "worker", "--label", "gpu=true"})
	if err != nil || o.Labels["gpu"] != "true" {
		t.Fatalf("%v %v", o.Labels, err)
	}
}

// kvoadm host label on a real API: set, change, remove, list; only a worker has labels; the
// server refuses a label the command would have.
func TestHostLabelOnTheAPI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv, err := apiserver.New(store.NewMemory(0), clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c := client.New(ts.URL)
	host := func(name string, comps v1.HostComponents) {
		t.Helper()
		if err := c.Create(ctx, &v1.Host{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Host"}, ObjectMeta: meta.ObjectMeta{Name: name},
			Spec: v1.HostSpec{InternalIP: "10.0.0.6", Components: comps}}); err != nil {
			t.Fatal(err)
		}
	}
	host("hv1", v1.HostComponents{Worker: &v1.WorkerSpec{}})
	host("cp-1", v1.HostComponents{ControlPlane: &v1.ControlPlaneSpec{}})
	var out bytes.Buffer
	run := func(name string, args ...string) error {
		t.Helper()
		out.Reset()
		set, remove, err := ParseHostLabels(args)
		if err != nil {
			t.Fatal(err)
		}
		return EditHostLabels(ctx, c, name, set, remove, &out)
	}
	if err := run("hv1"); err != nil || out.String() != "→ hv1 has no labels\n" {
		t.Fatalf("no labels: %v %q", err, out.String())
	}
	const stay = "→ silos already on hv1 stay there; a waiting silo whose hostSelector matches now is placed\n"
	if err := run("hv1", "gpu=true", "site=lan"); err != nil || out.String() != "→ hv1 is labelled gpu=true, site=lan\n"+stay {
		t.Fatalf("set: %v %q", err, out.String())
	}
	if err := run("hv1", "site=cloud", "gpu-", "never-"); err != nil || out.String() != "→ hv1 is labelled site=cloud\n"+stay {
		t.Fatalf("change and remove: %v %q", err, out.String())
	}
	if err := run("hv1"); err != nil || out.String() != "→ hv1 is labelled site=cloud\n" {
		t.Fatalf("list: %v %q", err, out.String())
	}
	var h v1.Host
	if err := c.Get(ctx, "Host", "", "hv1", &h); err != nil || !reflect.DeepEqual(h.Spec.Components.Worker.Labels, map[string]string{"site": "cloud"}) {
		t.Fatalf("stored: %v %v", h.Spec.Components.Worker.Labels, err)
	}
	if err := run("cp-1", "gpu=true"); err == nil || !strings.Contains(err.Error(), "cp-1 isn't a worker") {
		t.Fatalf("a control plane: %v", err)
	}
	if err := run("nope", "gpu=true"); !client.IsNotFound(err) {
		t.Fatalf("no such host: %v", err)
	}
	// The server checks too (kvo apply of a Host).
	if err := EditHostLabels(ctx, c, "hv1", map[string]string{"bad key": "x"}, nil, &out); err == nil || !strings.Contains(err.Error(), `spec.components.worker.labels: key "bad key"`) {
		t.Fatalf("a bad key past the command: %v", err)
	}
}
