package apiserver_test

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/kri/fake"
)

// kvo top over a real tunnel: the API server asks the silo's host, joins its answer with what
// the store says, and RBAC decides who sees it (a viewer sees its namespace's silos, not hosts;
// a worker sees none).
func TestUsageOverTheTunnel(t *testing.T) {
	e := setupAuth(t)
	_ = e.admin.Create(e.ctx, ns("dev"))
	_ = e.admin.Create(e.ctx, ns("other"))
	_ = e.admin.Create(e.ctx, host("hv2"))
	mk := func(name string, cpu int, mem string) *v1.Silo {
		s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "dev"},
			Spec: v1.SiloSpec{Runtime: "cloud-hypervisor", Resources: v1.Resources{Requests: v1.ResourceList{CPU: v1.Quantity(strconv.Itoa(cpu)), Memory: v1.Quantity(mem)}}}}
		if err := e.admin.Create(e.ctx, s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	web, idle := mk("web", 4, "8Gi"), mk("idle", 1, "256Mi")
	web.Status.Host = "hv2"
	if err := e.admin.UpdateStatus(e.ctx, web); err != nil {
		t.Fatal(err)
	}
	tok, _ := e.tokens.Create(e.ctx, "hv2", []string{"worker"}, time.Hour)
	cred, err := e.tlsClient(t, nil).Enroll(e.ctx, tok, "hv2", "worker")
	if err != nil {
		t.Fatal(err)
	}
	worker := e.tlsClient(t, &cred)

	rt := fake.New()
	id := kri.ID{Namespace: "dev", Name: "web", UID: web.UID}
	_ = rt.Create(e.ctx, kri.Spec{ID: id, Memory: 8 << 30})
	_ = rt.Start(e.ctx, id)
	cpu := 10.0
	rt.UsageOf = func(kri.ID) kri.Usage {
		cpu += 6.15
		return kri.Usage{CPUSeconds: cpu, Memory: 5 << 30, MemoryLimit: 8 << 30}
	}
	a := &agent.Agent{Client: worker, HostName: "hv2", Runtimes: map[string]kri.Runtime{"cloud-hypervisor": rt}, Clock: clock.Real{},
		UsageEvery: 100 * time.Millisecond,
		HostUsage: func(context.Context) (agent.HostCounters, error) {
			return agent.HostCounters{Cores: 16, Memory: 9 << 30, MemoryCapacity: 62 << 30}, nil
		}}
	go a.RunTunnel(e.ctx)
	go a.RunUsage(e.ctx)

	var u v1.SiloUsage
	for {
		u, err = e.admin.SiloUsage(e.ctx, "dev", "web")
		if err != nil {
			t.Fatal(err)
		}
		if u.CPU != nil || e.ctx.Err() != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if u.Host != "hv2" || u.Runtime != "cloud-hypervisor" || u.CPULimit != 4 || u.Memory == nil || *u.Memory != 5<<30 || u.MemoryLimit != 8<<30 || u.CPU == nil || *u.CPU <= 0 {
		t.Fatalf("web: %+v", u)
	}
	all, err := e.admin.SiloUsages(e.ctx, "dev")
	if err != nil || len(all) != 2 || all[0].Name != "idle" || all[0].Unknown != "not on a host yet" || all[1].Name != "web" || all[1].Memory == nil {
		t.Fatalf("every silo of dev: %+v %v", all, err)
	}
	hosts, err := e.admin.HostUsages(e.ctx)
	if err != nil || len(hosts) != 1 {
		t.Fatalf("hosts: %+v %v", hosts, err)
	}
	if h := hosts[0]; h.Name != "hv2" || h.CPUCapacity != 16 || h.Memory == nil || *h.Memory != 9<<30 || h.Silos != 1 ||
		h.Requested.CPU != 4 || h.Requested.Memory != 8<<30 || h.SilosUsing.Memory != 5<<30 {
		t.Fatalf("hv2: %+v", h)
	}
	prom, err := e.admin.Raw(e.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/dev/silos/-/usage?format=prometheus")
	if err != nil || !strings.Contains(string(prom), `kevaso_silo_memory_bytes{namespace="dev",name="web",host="hv2",runtime="cloud-hypervisor"} 5.36870912e+09`) ||
		strings.Contains(string(prom), `name="idle"`) {
		t.Fatalf("prometheus:\n%s\n%v", prom, err)
	}
	_ = idle

	// A viewer of dev: its silos, nothing else.
	_ = e.admin.Create(e.ctx, &v1.RoleBinding{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "RoleBinding"},
		ObjectMeta: meta.ObjectMeta{Name: "vic", Namespace: "dev"}, RoleRef: v1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
		Subjects: []v1.Subject{{Kind: "User", Name: "vic"}}})
	pid := pki.Identity{Type: "user", Name: "vic", Role: "member"}
	key, csr, _ := pki.NewKeyAndCSR(pid)
	cert, _ := e.ca.SignCSR(csr, pid, time.Now(), time.Hour)
	vic := e.tlsClient(t, &client.Credentials{Certificate: cert, Key: key})
	if _, err := vic.SiloUsages(e.ctx, "dev"); err != nil {
		t.Fatalf("viewer, dev's silos: %v", err)
	}
	if _, err := vic.SiloUsages(e.ctx, "other"); code(err) != http.StatusForbidden {
		t.Fatalf("viewer, another namespace: want 403, got %v", err)
	}
	if _, err := vic.SiloUsages(e.ctx, ""); code(err) != http.StatusForbidden {
		t.Fatalf("viewer, every namespace: want 403, got %v", err)
	}
	if _, err := vic.HostUsages(e.ctx); code(err) != http.StatusForbidden {
		t.Fatalf("viewer, hosts: want 403, got %v", err)
	}
	if _, err := worker.SiloUsage(e.ctx, "dev", "web"); code(err) != http.StatusForbidden {
		t.Fatalf("worker: want 403, got %v", err)
	}
	if _, err := e.admin.SiloUsage(e.ctx, "dev", "nope"); code(err) != http.StatusNotFound {
		t.Fatalf("no such silo: want 404, got %v", err)
	}
	if err := e.admin.Call(e.ctx, http.MethodPost, "/apis/kevaso/v1/namespaces/dev/silos/web/usage", nil, nil); code(err) != http.StatusMethodNotAllowed {
		t.Fatalf("POST: want 405, got %v", err)
	}
}
