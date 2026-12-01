package integration

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/kri/fake"
)

// File and env secrets on container silos (ADR 0009 addendum), through the API with the real
// agent and a fake container runtime: admission takes them (env with a warning the user sees, a
// file only in a folder under /run); the files are there before the init steps and the command,
// change in place when rotated; a rotated variable waits for the next start; the values leave the
// host when it stops; a silo placed on another host gets them there and leaves none behind.
func TestContainerFileAndEnvSecrets(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	for _, s := range []*v1.Secret{secretObj("tls-key", nil, "KEY-1"), secretObj("legacy-token", nil, "tok-1")} {
		if err := c.admin.Create(c.ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	saUses(t, c.ctx, c.admin, "web3", "app")
	app := func(s *v1.Silo) *v1.Silo {
		s.Spec.ServiceAccount = "app"
		s.Spec.Secrets = []v1.SiloSecret{{Name: "tls-key", Key: "token", Deliver: v1.DeliverFile, Path: "/run/secrets/tls.pem"}}
		s.Spec.Env = []v1.EnvVar{{Name: "LEGACY_TOKEN", ValueFrom: v1.EnvVarSource{SecretKeyRef: &v1.SecretKeySelector{Name: "legacy-token", Key: "token"}}}}
		return s
	}
	flatFile := func(s *v1.Silo) *v1.Silo {
		s.Spec.ServiceAccount = "app"
		s.Spec.Secrets = []v1.SiloSecret{{Name: "tls-key", Key: "token", Deliver: v1.DeliverFile, Path: "/run/tls.pem"}}
		return s
	}

	// Admission: a file straight in /run is refused on a container (its folder is mounted
	// read-only), not on a VM; OpenShell refuses a file outside /dev/shm, saying why, and takes env
	// (set when its sandbox is made) with a warning that a rotation waits for a reset.
	flat := flatFile(containerSilo("flat", "web3", "docker"))
	if err := c.admin.Create(c.ctx, flat); status(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "not in /run itself") {
		t.Fatalf("a file in /run on docker: %v", err)
	}
	vm := flatFile(silo("flat-vm", "web3"))
	if err := c.admin.Create(c.ctx, vm); err != nil {
		t.Fatalf("a file in /run on a VM: %v", err)
	}
	os := app(containerSilo("sandbox", "web3", "openshell-container"))
	if err := c.admin.Create(c.ctx, os); status(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "under /dev/shm/") || strings.Contains(err.Error(), "LEGACY_TOKEN") {
		t.Fatalf("a /run file on openshell: %v", err)
	}
	var osWarn []string
	c.admin.Warnings = func(w string) { osWarn = append(osWarn, w) }
	os = app(containerSilo("sandbox", "web3", "openshell-container"))
	os.Spec.Secrets[0].Path = "/dev/shm/tls.pem"
	if err := c.admin.Create(c.ctx, os); err != nil {
		t.Fatalf("env and a /dev/shm file on openshell: %v", err)
	}
	c.admin.Warnings = nil
	if len(osWarn) != 1 || !strings.Contains(osWarn[0], "kvo reset silo sandbox") {
		t.Fatalf("env on openshell warns that a rotation waits for a reset: %q", osWarn)
	}

	// Two hosts with the fake container runtime.
	boxes := map[string]*fake.Box{"hv1": fake.NewBox(), "hv2": fake.NewBox()}
	ctx, cancel := context.WithTimeout(c.ctx, 30*time.Second)
	defer cancel()
	for h, b := range boxes {
		a := &agent.Agent{Client: c.host(t, h), HostName: h, Runtimes: map[string]kri.Runtime{"docker": b}, Clock: clock.Real{}}
		defer runAgent(ctx, a)()
	}

	// The silo: accepted, with a warning for its env secret that kvo prints.
	var mu sync.Mutex
	var warnings []string
	c.admin.Warnings = func(w string) { mu.Lock(); warnings = append(warnings, w); mu.Unlock() }
	defer func() { c.admin.Warnings = nil }()
	s := app(containerSilo("api", "web3", "docker"))
	s.Spec.Init = &v1.Init{Steps: []v1.InitStep{{Name: "check", Run: "test -f /run/secrets/tls.pem"}}}
	if err := c.admin.Create(c.ctx, s); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(warnings) != 1 || !strings.Contains(warnings[0], "secret legacy-token is delivered as environment variables") || !strings.Contains(warnings[0], "docker inspect") {
		t.Fatalf("warnings: %q", warnings)
	}
	mu.Unlock()
	c.admin.Warnings = nil
	s.Status.Host = "hv1"
	if err := c.admin.UpdateStatus(c.ctx, s); err != nil {
		t.Fatal(err)
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for !ok() {
			select {
			case <-ctx.Done():
				t.Fatalf("waiting for %s", what)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	cond := func(want string) func() bool {
		return func() bool {
			var cur v1.Silo
			_ = c.admin.Get(c.ctx, "Silo", "web3", "api", &cur)
			for _, cd := range cur.Status.Conditions {
				if cd.Type == "SecretsDelivered" && cd.Status == meta.ConditionTrue && strings.Contains(cd.Message, want) {
					return true
				}
			}
			return false
		}
	}
	b1 := boxes["hv1"]
	id := func() kri.ID {
		var cur v1.Silo
		_ = c.admin.Get(c.ctx, "Silo", "web3", "api", &cur)
		return kri.ID{Namespace: "web3", Name: "api", UID: cur.UID}
	}()
	waitFor("the secrets in the running silo", func() bool {
		f, _ := b1.File(id, "/run/secrets/tls.pem")
		e, _ := b1.Env(id, "LEGACY_TOKEN")
		st, _ := b1.Status(ctx, id)
		return f == "KEY-1" && e == "tok-1" && st.State == kri.Running
	})
	if saw := b1.InitSaw["api/check"]; saw["/run/secrets/tls.pem"] != "KEY-1" {
		t.Fatalf("the init step didn't find the file: %v", saw)
	}
	calls := strings.Join(b1.Calls, "\n")
	if i, j := strings.Index(calls, "set-secrets"), strings.Index(calls, "init check"); i < 0 || j < 0 || i > j || j > strings.Index(calls, "start web3/api") {
		t.Fatalf("secrets set after the init step or the start:\n%s", calls)
	}
	waitFor("SecretsDelivered", cond("5 files (a tmpfs of the host's, mounted read-only), 1 environment variables; "+agent.EnvInEngineNote))

	// The file rotated: in place, no restart.
	starts := strings.Count(strings.Join(b1.Calls, "\n"), "start web3/api")
	var tls v1.Secret
	_ = c.admin.Get(c.ctx, "Secret", "web3", "tls-key", &tls)
	tls.Spec.Data = map[string][]byte{"token": []byte("KEY-2")}
	if err := c.admin.Update(c.ctx, &tls); err != nil {
		t.Fatal(err)
	}
	waitFor("the file rotated", func() bool { f, _ := b1.File(id, "/run/secrets/tls.pem"); return f == "KEY-2" })
	// The variable rotated: the command keeps its value until the next start, and the condition
	// says so.
	var tok v1.Secret
	_ = c.admin.Get(c.ctx, "Secret", "web3", "legacy-token", &tok)
	tok.Spec.Data = map[string][]byte{"token": []byte("tok-2")}
	if err := c.admin.Update(c.ctx, &tok); err != nil {
		t.Fatal(err)
	}
	waitFor("the pending variable said", cond("environment variables take effect at the next start"))
	if e, _ := b1.Env(id, "LEGACY_TOKEN"); e != "tok-1" {
		t.Fatalf("the running command's variable changed to %q", e)
	}
	if n := strings.Count(strings.Join(b1.Calls, "\n"), "start web3/api"); n != starts {
		t.Fatalf("restarted for a rotation (%d starts, was %d)", n, starts)
	}

	// Placed on another host: its secrets there, nothing of them left on the first.
	var cur v1.Silo
	for attempt := 0; ; attempt++ { // the agents write its status too: read again on a conflict
		_ = c.admin.Get(c.ctx, "Silo", "web3", "api", &cur)
		cur.Status.Host = "hv2"
		err := c.admin.UpdateStatus(c.ctx, &cur)
		if err == nil {
			break
		}
		if !client.IsConflict(err) || attempt == 20 {
			t.Fatal(err)
		}
	}
	b2 := boxes["hv2"]
	waitFor("the secrets on hv2", func() bool {
		f, _ := b2.File(id, "/run/secrets/tls.pem")
		e, _ := b2.Env(id, "LEGACY_TOKEN")
		return f == "KEY-2" && e == "tok-2"
	})
	// hv1's copy is stopped, its secret values off the host; with no handoff from hv1 it is kept
	// with its data, not deleted (review claim A, K-004).
	waitFor("no secret value left on hv1", func() bool { return b1.HostValues(id) == 0 })
	if st, _ := b1.Status(ctx, id); st.State == kri.Running {
		t.Fatalf("still running on hv1: %s", st.State)
	}

	// The silo takes them another way (the local endpoint): off the host.
	// The agents write its status meanwhile: a conflict is read again and tried again.
	for attempt := 0; ; attempt++ {
		_ = c.admin.Get(c.ctx, "Silo", "web3", "api", &cur)
		cur.Spec.Env = nil
		cur.Spec.Secrets = []v1.SiloSecret{{Name: "tls-key", Key: "token", Deliver: v1.DeliverBroker}}
		err := c.admin.Update(c.ctx, &cur)
		if err == nil {
			break
		}
		if !client.IsConflict(err) || attempt == 20 {
			t.Fatal(err)
		}
	}
	// Its service account's 4 identity files stay.
	waitFor("the values gone from hv2", func() bool {
		f, _ := b2.File(id, "/run/secrets/tls.pem")
		return f == "" && b2.HostValues(id) == 4
	})

	// Deleted: nothing left.
	if err := c.admin.Delete(c.ctx, "Silo", "web3", "api"); err != nil {
		t.Fatal(err)
	}
	waitFor("deleted on hv2", func() bool { return !b2.Known(id) })
}
