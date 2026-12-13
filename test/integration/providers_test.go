package integration

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/controlplane"
	"kevaso.com/core/internal/plugins"
	"kevaso.com/core/sdk/drivertest"
	"kevaso.com/core/sdk/kdi"
	"kevaso.com/core/sdk/khi"
)

// A provider plugin in a real control plane (M11): its machines are recognised among the hosts; a
// silo with a LoadBalancer service on its provider and its storage class lands on one of them,
// gets node ports, the balancer's address, and a volume created and attached; an IngressClass
// with DNS publishes its host names at the controller's balancer address; and deleting the silo
// waits for the host to unmount the volume, detaches it (taking a while), deletes it and the
// balancer, and only then lets the silo go.
func TestProviderPlugin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir, _ := os.MkdirTemp("/tmp", "kvp")
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	fake := drivertest.New()
	fake.Machines["203.0.113.5"] = khi.HostInfo{ID: "42", Region: "ca-central", PrivateAddress: "192.168.130.5"}
	fake.DetachSlow = 2
	reg := &plugins.Registry{Dir: filepath.Join(dir, "plugins")}
	if err := reg.Add(ctx, plugins.Local("fake", "0.0.0", fake)); err != nil {
		t.Fatal(err)
	}
	if _, err := controlplane.Start(ctx, controlplane.Config{Create: true, ClusterName: "it", HostName: "cp-1", InternalIP: "127.0.0.1",
		DataDir: filepath.Join(dir, "cp"), Listen: "127.0.0.1:0", AdminSocket: filepath.Join(dir, "a.sock"), Heartbeat: 100 * time.Millisecond,
		Plugins: reg}); err != nil {
		t.Fatal(err)
	}
	admin := client.NewUnix(filepath.Join(dir, "a.sock"))
	fakeStorageClasses(ctx, t, admin)
	tm := func(k string) meta.TypeMeta { return meta.TypeMeta{APIVersion: v1.APIVersion, Kind: k} }
	eventually := func(what string, cond func() (bool, string)) {
		t.Helper()
		last := ""
		for ctx.Err() == nil {
			ok, s := cond()
			if ok {
				return
			}
			last = s
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("%s: never happened; last: %s", what, last)
	}
	// Two workers: w1 is one of the plugin's machines, home isn't.
	for name, addr := range map[string]string{"w1": "203.0.113.5", "home": "198.51.100.9"} {
		h := &v1.Host{TypeMeta: tm("Host"), ObjectMeta: meta.ObjectMeta{Name: name, Labels: map[string]string{"site": name}},
			Spec: v1.HostSpec{ExternalIP: addr, Components: v1.HostComponents{Worker: &v1.WorkerSpec{Runtimes: []v1.RuntimeSpec{{Name: "docker"}}}}}}
		if err := admin.Create(ctx, h); err != nil {
			t.Fatal(err)
		}
		writeHostStatus(ctx, t, admin, h, func(h *v1.Host) {
			now := time.Now().UTC().Truncate(time.Second)
			meta.SetCondition(&h.Status.Conditions, meta.Condition{Type: "Ready", Status: meta.ConditionTrue, Reason: "WorkerUp"}, now)
			h.Status.LastHeartbeat = &now
			h.Status.Runtimes = map[string]v1.RuntimeStatus{"docker": {State: "Ready"}}
			h.Status.Allocatable = v1.HostResources{CPU: 8, Memory: "16Gi"}
		})
	}
	go func() { // the workers' heartbeats
		for ctx.Err() == nil {
			for _, name := range []string{"w1", "home"} {
				var h v1.Host
				if admin.Get(ctx, "Host", "", name, &h) == nil {
					now := time.Now().UTC().Truncate(time.Second)
					meta.SetCondition(&h.Status.Conditions, meta.Condition{Type: "Ready", Status: meta.ConditionTrue, Reason: "WorkerUp"}, now)
					h.Status.LastHeartbeat = &now
					_ = admin.UpdateStatus(ctx, &h)
				}
			}
			time.Sleep(time.Second)
		}
	}()
	eventually("w1 recognised as the plugin's", func() (bool, string) {
		var h v1.Host
		_ = admin.Get(ctx, "Host", "", "w1", &h)
		return h.Status.Provider != nil && h.Status.Provider.ID == "42" && h.Status.Provider.Region == "ca-central", ""
	})
	var w1 v1.Host
	_ = admin.Get(ctx, "Host", "", "w1", &w1)
	if w1.Labels[v1.LabelProvider] != w1.Status.Provider.Name || w1.Labels["site"] != "w1" { // kept by the API from status.provider
		t.Fatalf("w1's labels: %v (provider %s)", w1.Labels, w1.Status.Provider.Name)
	}
	var home v1.Host
	_ = admin.Get(ctx, "Host", "", "home", &home)
	if home.Status.Provider != nil {
		t.Fatalf("home isn't the plugin's: %+v", home.Status.Provider)
	}
	if _, ok := home.Labels[v1.LabelProvider]; ok {
		t.Fatalf("home has a provider label: %v", home.Labels)
	}

	for _, n := range []string{"payments"} { // kevaso-system: every cluster has it
		if err := admin.Create(ctx, ns(n)); err != nil {
			t.Fatal(err)
		}
	}
	makeClaim(ctx, t, admin, "payments", "db-data", "fake-block", "10Gi")
	db := &v1.Silo{TypeMeta: tm("Silo"), ObjectMeta: meta.ObjectMeta{Name: "db", Namespace: "payments"},
		Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "postgres:17"}, Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}},
			Ports:    []v1.SiloPort{{Name: "pg", Port: 5432}},
			Services: []v1.SiloService{{Type: v1.ServiceLoadBalancer, LoadBalancer: &v1.LoadBalancerSpec{Provider: "fake"}, Ports: []v1.ServicePort{{Port: "pg"}}}},
			Volumes:  []v1.Volume{{Name: "data", Claim: "db-data", MountPath: "/var/lib/postgresql/data"}}}}
	if err := admin.Create(ctx, db); err != nil {
		t.Fatal(err)
	}
	// running plays the agent: the silo runs where it was placed (a balancer sends only to a
	// running silo, its routeWhen).
	running := func(ns, name, siloIP string) {
		t.Helper()
		eventually(name+" running", func() (bool, string) {
			var cur v1.Silo
			if err := admin.Get(ctx, "Silo", ns, name, &cur); err != nil || cur.Status.Host == "" {
				return false, "not placed"
			}
			if cur.Status.Phase == "Running" {
				return true, ""
			}
			cur.Status.Phase, cur.Status.SiloIP = "Running", siloIP
			err := admin.UpdateStatus(ctx, &cur)
			return false, fmt.Sprint(err)
		})
	}
	eventually("db's volume attached", func() (bool, string) {
		var s v1.Silo
		_ = admin.Get(ctx, "Silo", "payments", "db", &s)
		return len(s.Status.Volumes) == 1 && s.Status.Volumes[0].AttachedTo == "w1", volMsgs(s.Status.Volumes)
	})
	running("payments", "db", "10.64.0.2")
	// Scheduled on w1, not home; node port, address, volume attached.
	eventually("db placed with its load balancer and volume", func() (bool, string) {
		var s v1.Silo
		_ = admin.Get(ctx, "Silo", "payments", "db", &s)
		ok := s.Status.Host == "w1" && s.Status.Service.LoadBalancerIP == "198.51.100.10" && len(s.Status.Service.NodePorts) == 1 &&
			s.Status.Service.NodePorts[0].NodePort == v1.NodePortMin && len(s.Status.Service.SourceRanges) == 1 &&
			len(s.Status.Volumes) == 1 && s.Status.Volumes[0].AttachedTo == "w1" && s.Status.Volumes[0].Device != "" &&
			s.Status.Volumes[0].Region == "ca-central"
		return ok, s.Status.Host + " " + s.Status.Service.LoadBalancerIP + " " + strings.Join(s.Finalizers, ",") + " " + condMsgs(s.Status.Conditions) + volMsgs(s.Status.Volumes)
	})
	var s v1.Silo
	_ = admin.Get(ctx, "Silo", "payments", "db", &s)
	if m := meta.FindCondition(s.Status.Conditions, "Scheduled"); m == nil || !strings.Contains(m.Message, "w1") {
		t.Fatalf("scheduled: %+v", m)
	}
	// Heartbeats and status writes don't reach the cloud: with nothing changed, three seconds of
	// heartbeats from both workers make no plugin calls.
	before := len(fake.CallLog())
	time.Sleep(3 * time.Second)
	if extra := fake.CallLog()[before:]; len(extra) > 0 {
		t.Fatalf("plugin called with nothing changed: %v", extra)
	}
	_, vols, _ := fake.Snapshot()
	if lb, _ := fake.LBOf("payments", "silo/db"); len(lb.Backends) != 1 || lb.Backends[0].ID != "42" || lb.Ports[0].NodePort != v1.NodePortMin {
		t.Fatalf("load balancer the plugin got: %+v", lb)
	}
	if len(vols) != 1 {
		t.Fatalf("volumes: %+v", vols)
	}

	// A silo on a class only the plugin's machines serve, held to home by a label: no host fits.
	makeClaim(ctx, t, admin, "payments", "stray-x", "fake-block", "1Gi")
	stray := &v1.Silo{TypeMeta: tm("Silo"), ObjectMeta: meta.ObjectMeta{Name: "stray", Namespace: "payments"},
		Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "busybox"}, Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}},
			Placement: v1.Placement{HostSelector: map[string]string{"site": "home"}},
			Volumes:   []v1.Volume{{Name: "x", Claim: "stray-x", MountPath: "/x"}}}}
	if err := admin.Create(ctx, stray); err != nil {
		t.Fatal(err)
	}
	eventually("stray unschedulable, saying why", func() (bool, string) {
		var x v1.Silo
		_ = admin.Get(ctx, "Silo", "payments", "stray", &x)
		c := meta.FindCondition(x.Status.Conditions, "Scheduled")
		return c != nil && c.Reason == "Unschedulable" && strings.Contains(c.Message, "home: class fake-block needs a fake machine"), condMsgs(x.Status.Conditions)
	})

	// Ingress host names published through the class's DNS provider, at the controller's address.
	ingress := &v1.Silo{TypeMeta: tm("Silo"), ObjectMeta: meta.ObjectMeta{Name: "ingress", Namespace: "kevaso-system"},
		Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "caddy"}, Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "512Mi"}},
			Ports: []v1.SiloPort{{Name: "https", Port: 443}},
			Services: []v1.SiloService{{Type: v1.ServiceLoadBalancer, LoadBalancer: &v1.LoadBalancerSpec{Provider: "fake"},
				Ports: []v1.ServicePort{{Port: "https"}}}}}}
	if err := admin.Create(ctx, ingress); err != nil {
		t.Fatal(err)
	}
	running("kevaso-system", "ingress", "10.64.0.3")
	if err := admin.Create(ctx, &v1.IngressClass{TypeMeta: tm("IngressClass"), ObjectMeta: meta.ObjectMeta{Name: "web"},
		Spec: v1.IngressClassSpec{Controller: v1.IngressController{Driver: "nginx", Silo: "ingress", Namespace: "kevaso-system"}, DNS: &v1.IngressDNS{Provider: "fake-dns", TTL: 120},
			Hosts: []v1.HostAssignment{{Host: "shop.example.com", Namespaces: []string{"payments"}}, {Host: "db.example.com", Namespaces: []string{"payments"}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &v1.Ingress{TypeMeta: tm("Ingress"), ObjectMeta: meta.ObjectMeta{Name: "shop", Namespace: "payments"},
		Spec: v1.IngressSpec{IngressClass: "web", Hosts: []string{"shop.example.com"}, TLS: v1.IngressTLS{Issuer: "internal-ca"},
			Rules: []v1.IngressRule{{Path: "/", Service: v1.IngressTarget{Name: "db", Port: "pg"}}}}}); err != nil {
		t.Fatal(err)
	}
	var ctrlIP string
	eventually("shop.example.com published", func() (bool, string) {
		var x v1.Silo
		_ = admin.Get(ctx, "Silo", "kevaso-system", "ingress", &x)
		ctrlIP = x.Status.Service.LoadBalancerIP
		_, _, recs := fake.Snapshot()
		r, ok := recs["shop.example.com/A"]
		var ing v1.Ingress
		_ = admin.Get(ctx, "Ingress", "payments", "shop", &ing)
		return ok && ctrlOK(ctrlIP, r) && r.TTL == 120 && r.Owner == "kevaso:it/dns/payments" && len(ing.Status.DNSNames) == 1,
			ctrlIP + " " + condMsgs(ing.Status.Conditions) + condMsgs(x.Status.Conditions)
	})
	// A DNSRecord pointing at a service publishes its outside address: db's load balancer, from
	// db's own service; deleting the record takes it down.
	if err := admin.Create(ctx, &v1.DNSRecord{TypeMeta: tm("DNSRecord"), ObjectMeta: meta.ObjectMeta{Name: "db", Namespace: "payments"},
		Spec: v1.DNSRecordSpec{Provider: "fake-dns", Name: "db.example.com", Target: &v1.DNSTarget{Service: "db"}}}); err != nil {
		t.Fatal(err)
	}
	eventually("db.example.com published at db's load balancer", func() (bool, string) {
		_, _, recs := fake.Snapshot()
		r, ok := recs["db.example.com/A"]
		var x v1.DNSRecord
		_ = admin.Get(ctx, "DNSRecord", "payments", "db", &x)
		return ok && strings.Join(r.Values, ",") == "198.51.100.10" && r.Owner == "kevaso:it/dns/payments" && len(x.Status.Published) == 1, condMsgs(x.Status.Conditions)
	})
	if err := admin.Delete(ctx, "DNSRecord", "payments", "db"); err != nil {
		t.Fatal(err)
	}
	eventually("db.example.com goes with its DNSRecord", func() (bool, string) {
		_, _, recs := fake.Snapshot()
		_, ok := recs["db.example.com/A"]
		return !ok, fmt.Sprint(recs)
	})
	// The Ingress's record is a DNSRecord it owns, and a TXT record written by hand at the same
	// name lives beside it (one owner per namespace).
	var made v1.DNSRecord
	if err := admin.Get(ctx, "DNSRecord", "payments", v1.IngressRecordName("shop", "shop.example.com"), &made); err != nil || len(made.OwnerReferences) != 1 || made.OwnerReferences[0].Name != "shop" {
		t.Fatalf("the Ingress's DNSRecord: %v %+v", err, made.OwnerReferences)
	}
	if err := admin.Create(ctx, &v1.DNSRecord{TypeMeta: tm("DNSRecord"), ObjectMeta: meta.ObjectMeta{Name: "verify", Namespace: "payments"},
		Spec: v1.DNSRecordSpec{Provider: "fake-dns", Name: "shop.example.com", Type: "TXT", Values: []string{"site-verification=abc"}}}); err != nil {
		t.Fatal(err)
	}
	eventually("the TXT record published beside the A", func() (bool, string) {
		_, _, recs := fake.Snapshot()
		r, ok := recs["shop.example.com/TXT"]
		var x v1.DNSRecord
		_ = admin.Get(ctx, "DNSRecord", "payments", "verify", &x)
		return ok && r.Owner == "kevaso:it/dns/payments" && len(recs) == 2, condMsgs(x.Status.Conditions)
	})
	if err := admin.Delete(ctx, "Ingress", "payments", "shop"); err != nil {
		t.Fatal(err)
	}
	eventually("the A record goes with the Ingress, the TXT stays", func() (bool, string) {
		_, _, recs := fake.Snapshot()
		var ing v1.Ingress
		err := admin.Get(ctx, "Ingress", "payments", "shop", &ing)
		_, txt := recs["shop.example.com/TXT"]
		return len(recs) == 1 && txt && client.IsNotFound(err), fmt.Sprint(recs)
	})
	if err := admin.Delete(ctx, "DNSRecord", "payments", "verify"); err != nil {
		t.Fatal(err)
	}
	eventually("the TXT record goes with its DNSRecord", func() (bool, string) {
		_, _, recs := fake.Snapshot()
		var x v1.DNSRecord
		err := admin.Get(ctx, "DNSRecord", "payments", "verify", &x)
		return len(recs) == 0 && client.IsNotFound(err), fmt.Sprint(recs)
	})

	// The agent says it mounted the volume; then the silo is deleted.
	setMounted := func(m bool) {
		t.Helper()
		for i := 0; i < 10; i++ {
			var cur v1.Silo
			if err := admin.Get(ctx, "Silo", "payments", "db", &cur); err != nil {
				t.Fatal(err)
			}
			cur.Status.Volumes[0].Mounted = m
			if err := admin.UpdateStatus(ctx, &cur); err == nil {
				return
			}
		}
		t.Fatal("couldn't set mounted")
	}
	setMounted(true)
	if err := admin.Delete(ctx, "Silo", "payments", "db"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	var held v1.Silo
	if err := admin.Get(ctx, "Silo", "payments", "db", &held); err != nil {
		t.Fatalf("the silo went while its volume was still mounted: %v", err)
	}
	if !strings.Contains(volMsgs(held.Status.Volumes), "waiting for w1 to unmount it") {
		t.Fatalf("while mounted: %s", volMsgs(held.Status.Volumes))
	}
	setMounted(false)                                                               // the agent removed the container and unmounted
	if err := admin.Delete(ctx, "VolumeClaim", "payments", "db-data"); err != nil { // its data goes with its claim (class: Delete)
		t.Fatal(err)
	}
	eventually("volume detached (slowly) and deleted, silo gone, and its balancer", func() (bool, string) {
		_, vols, _ := fake.Snapshot()
		var x v1.Silo
		err := admin.Get(ctx, "Silo", "payments", "db", &x)
		_, there := fake.LBOf("payments", "silo/db")
		return len(vols) == 0 && !there && client.IsNotFound(err), volMsgs(x.Status.Volumes) + strings.Join(x.Finalizers, ",")
	})
	detaches := 0
	for _, c := range fake.CallLog() {
		if strings.HasPrefix(c, "detach ") {
			detaches++
		}
	}
	if detaches < 3 {
		t.Errorf("a slow detach is asked again until it's done: %d calls (%v)", detaches, fake.CallLog())
	}
}

func ctrlOK(ip string, r kdi.Record) bool {
	return ip != "" && len(r.Values) == 1 && r.Values[0] == ip
}

func condMsgs(cs []meta.Condition) string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Type+"="+string(c.Status)+" "+c.Reason+": "+c.Message)
	}
	return strings.Join(out, "; ")
}

func volMsgs(vs []v1.VolumeStatus) string {
	var out []string
	for _, v := range vs {
		out = append(out, v.Name+": "+v.Message)
	}
	return strings.Join(out, "; ")
}
