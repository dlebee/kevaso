package names

import (
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// The design's example (§7.0): api-blue in payments, service api, on ovh-1 (internal 10.0.0.5,
// external 51.38.10.20, mesh 10.63.0.2); https on the external IP. mon, on the same host, has
// metrics on the internal IP. One service per silo here: names answer per silo for now (see
// TestResolvePerService).
func view() View {
	ovh := &v1.Host{ObjectMeta: meta.ObjectMeta{Name: "ovh-1"}, Spec: v1.HostSpec{InternalIP: "10.0.0.5", ExternalIP: "51.38.10.20"}}
	ovh.Status.Network.MeshIP = "10.63.0.2"
	lan := &v1.Host{ObjectMeta: meta.ObjectMeta{Name: "lan-1"}, Spec: v1.HostSpec{InternalIP: "192.168.1.20"}}
	lan.Status.Network.MeshIP = "10.63.0.3"

	api := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "api-blue", Namespace: "payments"}}
	api.Spec.Ports = []v1.SiloPort{{Name: "http", Port: 8080}, {Name: "https", Port: 8443}}
	api.Spec.Services = []v1.SiloService{{Name: "api", Type: v1.ServiceHostPort, Ports: []v1.ServicePort{
		{Port: "http", AllowFrom: []string{"nginx-public"}},
		{Port: "https", As: 443},
	}}}
	api.Status.Host, api.Status.SiloIP, api.Status.Phase = "ovh-1", "10.64.2.7", "Running"

	mon := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "mon", Namespace: "payments"}}
	mon.Spec.Ports = []v1.SiloPort{{Name: "metrics", Port: 9090}}
	mon.Spec.Services = []v1.SiloService{{Type: v1.ServiceHostPort, HostPort: &v1.HostPortSource{Worker: v1.NetworkInternal}, Ports: []v1.ServicePort{{Port: "metrics"}}}}
	mon.Status.Host, mon.Status.SiloIP, mon.Status.Phase = "ovh-1", "10.64.2.6", "Running"

	db := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "db", Namespace: "payments"}}
	db.Spec.Ports = []v1.SiloPort{{Name: "pg", Port: 5432}}
	db.Spec.Services = []v1.SiloService{{Ports: []v1.ServicePort{{Port: "pg", AllowFrom: []string{"api-blue"}}}}}
	db.Status.Host, db.Status.SiloIP = "lan-1", "10.64.3.4"

	// Held by routeWhen: ready, and not ready.
	slow := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "slow", Namespace: "payments"}}
	slow.Spec.Ports = []v1.SiloPort{{Name: "http", Port: 80}}
	slow.Spec.Probes = &v1.Probes{Readiness: &v1.Probe{TCP: &v1.TCPProbe{Port: "http"}}}
	slow.Spec.Services = []v1.SiloService{{Type: v1.ServiceHostPort, RouteWhen: v1.RouteWhenReady, Ports: []v1.ServicePort{{Port: "http"}}}}
	slow.Status.Host, slow.Status.SiloIP = "ovh-1", "10.64.2.9"

	// An internal host port, not running: the name exists for a host, with no address.
	cron := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "cron", Namespace: "payments"}}
	cron.Spec.Ports = []v1.SiloPort{{Name: "http", Port: 8081}}
	cron.Spec.Services = []v1.SiloService{{Type: v1.ServiceHostPort, HostPort: &v1.HostPortSource{Worker: v1.NetworkInternal}, Ports: []v1.ServicePort{{Port: "http"}}}}
	cron.Status.Host = "ovh-1"

	// No service: no name.
	worker := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "worker", Namespace: "payments"}}
	worker.Status.Host, worker.Status.SiloIP = "ovh-1", "10.64.2.8"

	// A set's instances behind a Service.
	rpc0 := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "rpc-0", Namespace: "web3", Labels: map[string]string{"app": "rpc"}}}
	rpc0.Spec.Ports = []v1.SiloPort{{Name: "rpc", Port: 8545}}
	rpc0.Spec.Services = []v1.SiloService{{Type: v1.ServiceHostPort, HostPort: &v1.HostPortSource{Worker: v1.NetworkInternal}, Ports: []v1.ServicePort{{Port: "rpc"}}}}
	rpc0.Status.Host, rpc0.Status.SiloIP = "lan-1", "10.64.3.5"
	svc := &v1.Service{ObjectMeta: meta.ObjectMeta{Name: "rpc", Namespace: "web3"}}
	svc.Status.ClusterIP = "10.65.0.1"
	svc.Status.Endpoints = []v1.ServiceEndpoint{{Silo: "rpc-0", Host: "lan-1", SiloIP: "10.64.3.5"}}

	return View{Silos: []*v1.Silo{api, mon, db, slow, cron, worker, rpc0}, Services: []*v1.Service{svc}, Hosts: []*v1.Host{ovh, lan}}
}

func TestResolve(t *testing.T) {
	const (
		nx      = "NXDOMAIN"
		nodata  = "NODATA"
		refused = "REFUSED"
		forward = "FORWARD"
	)
	v := view()
	cases := []struct {
		name string
		from Asker
		want string // addresses, or one of the outcomes above
	}{
		// The plain name, by who asks.
		{"api.payments.kevaso", FromSilo, "10.64.2.7"},
		// A host never reaches a silo by its mesh address: the internal answer, NXDOMAIN without one.
		{"api.payments.kevaso", FromHost, nx},               // HostPort on external only
		{"mon.payments.kevaso", FromHost, "10.0.0.5"},       // HostPort on internal
		{"db.payments.kevaso", FromHost, nx},                // no host port at all
		{"slow.payments.kevaso", FromHost, nx},              // external only (held, too)
		{"rpc.web3.kevaso", FromHost, "192.168.1.20"},       // a Service: its endpoint's internal way
		{"cron.payments.kevaso", FromHost, nodata},          // an internal way in, not running now
		{"api.payments.mesh.kevaso", FromHost, "10.64.2.7"}, // the mesh by name: still answered
		{"api.payments.kevaso", FromNetwork, "51.38.10.20"}, // no internal answer: external
		{"api.payments.kevaso", FromOutside, "51.38.10.20"},
		{"mon.payments.kevaso", FromNetwork, "10.0.0.5"},
		{"mon.payments.kevaso", FromOutside, nodata},
		{"mon.payments.kevaso", FromSilo, "10.64.2.6"},
		{"API.Payments.kevaso.", FromSilo, "10.64.2.7"},
		// Not reachable from there: no answer. db opens nothing on a host.
		{"db.payments.kevaso", FromOutside, nodata},
		{"db.payments.kevaso", FromNetwork, nodata},
		{"db.payments.kevaso", FromSilo, "10.64.3.4"},
		// A machine on the network gets external when there's no internal answer.
		{"slow.payments.kevaso", FromNetwork, nodata}, // held: nothing anywhere
		// Each network by name, for those who may.
		{"api.payments.mesh.kevaso", FromHost, "10.64.2.7"},
		{"api.payments.internal.kevaso", FromHost, nodata},
		{"api.payments.external.kevaso", FromHost, "51.38.10.20"},
		{"api.payments.internal.kevaso", FromNetwork, nodata},
		{"mon.payments.internal.kevaso", FromHost, "10.0.0.5"},
		{"mon.payments.internal.kevaso", FromNetwork, "10.0.0.5"},
		{"mon.payments.external.kevaso", FromHost, nodata},
		{"api.payments.external.kevaso", FromNetwork, "51.38.10.20"},
		{"api.payments.external.kevaso", FromOutside, "51.38.10.20"},
		{"api.payments.mesh.kevaso", FromNetwork, refused},
		{"api.payments.internal.kevaso", FromOutside, refused},
		{"api.payments.mesh.kevaso", FromOutside, refused},
		// A silo: services by plain name only.
		{"api.payments.mesh.kevaso", FromSilo, refused},
		{"api.payments.external.kevaso", FromSilo, refused},
		{"ovh-1.mesh.kevaso", FromSilo, refused},
		// Hosts.
		{"ovh-1.mesh.kevaso", FromHost, "10.63.0.2"},
		{"ovh-1.internal.kevaso", FromHost, "10.0.0.5"},
		{"ovh-1.external.kevaso", FromHost, "51.38.10.20"},
		{"lan-1.external.kevaso", FromHost, nodata}, // it has none
		{"ovh-1.internal.kevaso", FromNetwork, "10.0.0.5"},
		{"ovh-1.mesh.kevaso", FromNetwork, refused},
		{"ovh-1.external.kevaso", FromOutside, "51.38.10.20"},
		{"ovh-1.internal.kevaso", FromOutside, refused},
		{"nope.mesh.kevaso", FromHost, nx},
		// Held by routeWhen: the name exists, with no address.
		{"slow.payments.kevaso", FromSilo, nodata},
		{"slow.payments.external.kevaso", FromHost, nodata},
		// The service has the name, not the silo; a silo without a service has none.
		{"api-blue.payments.kevaso", FromSilo, nx},
		{"worker.payments.kevaso", FromSilo, nx},
		{"nope.payments.kevaso", FromSilo, nx},
		// A Service: its cluster IP on the mesh, its endpoints' hosts on the others.
		{"rpc.web3.kevaso", FromSilo, "10.65.0.1"},
		{"rpc.web3.internal.kevaso", FromHost, "192.168.1.20"},
		{"rpc.web3.kevaso", FromNetwork, "192.168.1.20"},
		{"rpc.web3.kevaso", FromOutside, nodata},
		{"rpc-0.web3.kevaso", FromSilo, "10.64.3.5"},
		// Shapes that aren't names.
		{"kevaso", FromHost, nx},
		{"api.kevaso", FromSilo, nx},
		{"a.b.c.kevaso", FromHost, nx},
		// Short names, inside a silo of payments.
		{"api", FromSilo, "10.64.2.7"},
		{"rpc.web3", FromSilo, "10.65.0.1"},
		{"example.com", FromSilo, forward},
		{"ubuntu.com.", FromSilo, forward},
		{"api", FromHost, forward}, // only silos have short names
	}
	for _, c := range cases {
		a := Resolve(Question{Name: c.name, From: c.from, Namespace: "payments"}, v)
		got := ""
		switch {
		case !a.InZone:
			got = forward
		case a.Refused:
			got = refused
		case !a.Found:
			got = nx
		case len(a.IPs) == 0:
			got = nodata
		default:
			var ips []string
			for _, ip := range a.IPs {
				ips = append(ips, ip.String())
			}
			got = strings.Join(ips, " ")
		}
		if got != c.want {
			t.Errorf("%s asks %s: %s, want %s", c.from, c.name, got, c.want)
		}
	}
	// Another suffix: kevaso names are no longer ours.
	v.Suffix = "corp"
	if a := Resolve(Question{Name: "api.payments.corp", From: FromSilo}, v); len(a.IPs) != 1 {
		t.Errorf("suffix corp: %+v", a)
	}
	if a := Resolve(Question{Name: "api.payments.kevaso", From: FromHost}, v); a.InZone {
		t.Errorf("suffix corp, kevaso asked: %+v", a)
	}
}

func TestOwnerAndHolder(t *testing.T) {
	v := view()
	if s, _ := Owner("payments", "api", v.Silos, v.Services); s == nil || s.Name != "api-blue" {
		t.Fatalf("api's owner: %v", s)
	}
	if got := Holder("payments", "api", "silo/api-green", v.Silos, v.Services); got != "silo/api-blue" {
		t.Errorf("holder %q", got)
	}
	if got := Holder("payments", "api", "silo/api-blue", v.Silos, v.Services); got != "" {
		t.Errorf("its own name: %q", got)
	}
	if got := Holder("web3", "rpc", "silo/x", v.Silos, v.Services); got != "service/rpc" {
		t.Errorf("a Service's name: %q", got)
	}
	for _, ns := range []string{"mesh", "internal", "external"} {
		if !Reserved(ns) {
			t.Errorf("%s isn't reserved", ns)
		}
	}
	if Reserved("payments") {
		t.Error("payments reserved")
	}
}

// Each of a silo's services is its own name (networking v2): a name answers on the networks its
// own service opens on, not on those another service of the same silo opens on.
func TestResolvePerService(t *testing.T) {
	ovh := &v1.Host{ObjectMeta: meta.ObjectMeta{Name: "ovh-1"}, Spec: v1.HostSpec{InternalIP: "10.0.0.5", ExternalIP: "51.38.10.20"}}
	s := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "api-blue", Namespace: "payments"}}
	s.Spec.Ports = []v1.SiloPort{{Name: "http", Port: 8080}, {Name: "https", Port: 8443}, {Name: "metrics", Port: 9090}}
	s.Spec.Services = []v1.SiloService{
		{Name: "api", Ports: []v1.ServicePort{{Port: "http", AllowFrom: []string{"nginx-public"}}}},
		{Name: "api-https", Type: v1.ServiceHostPort, Ports: []v1.ServicePort{{Port: "https", As: 443}}},
		{Name: "api-metrics", Type: v1.ServiceHostPort, HostPort: &v1.HostPortSource{Worker: v1.NetworkInternal}, Ports: []v1.ServicePort{{Port: "metrics"}}},
	}
	s.Status.Host, s.Status.SiloIP, s.Status.Phase = "ovh-1", "10.64.2.7", "Running"
	v := View{Silos: []*v1.Silo{s}, Hosts: []*v1.Host{ovh}}
	for _, c := range []struct {
		name string
		from Asker
		want string
	}{
		{"api.payments.kevaso", FromSilo, "10.64.2.7"},
		{"api.payments.external.kevaso", FromHost, ""},
		{"api.payments.internal.kevaso", FromHost, ""},
		{"api-https.payments.external.kevaso", FromHost, "51.38.10.20"},
		{"api-https.payments.internal.kevaso", FromHost, ""},
		{"api-https.payments.kevaso", FromNetwork, "51.38.10.20"},
		{"api-metrics.payments.internal.kevaso", FromHost, "10.0.0.5"},
		{"api-metrics.payments.external.kevaso", FromHost, ""},
	} {
		a := Resolve(Question{Name: c.name, From: c.from, Namespace: "payments"}, v)
		var ips []string
		for _, ip := range a.IPs {
			ips = append(ips, ip.String())
		}
		if got := strings.Join(ips, " "); !a.Found || got != c.want {
			t.Errorf("%s asks %s: %v %q, want %q", c.from, c.name, a.Found, got, c.want)
		}
	}
}

// A HostPort service on an IP answers with that IP's address, on the network the address is on,
// while its silo holds it; and each service has its own readiness gate.
func TestResolveServiceOnAnIP(t *testing.T) {
	h := &v1.Host{ObjectMeta: meta.ObjectMeta{Name: "metal-1"}, Spec: v1.HostSpec{ExternalIP: "51.38.10.20", InternalIP: "10.0.0.5",
		Addresses: []v1.HostAddress{{Name: "mail", Kind: v1.NetworkExternal, Address: "51.38.10.21"}, {Name: "back", Kind: v1.NetworkInternal, Address: "10.0.0.21"}}}}
	s := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "mx", Namespace: "mail", UID: "u-mx"}}
	s.Spec.Ports = []v1.SiloPort{{Name: "smtp", Port: 2525}, {Name: "admin", Port: 9000}}
	s.Spec.Probes = &v1.Probes{Readiness: &v1.Probe{TCP: &v1.TCPProbe{Port: "smtp"}}}
	s.Spec.Services = []v1.SiloService{
		{Name: "smtp", Type: v1.ServiceHostPort, HostPort: &v1.HostPortSource{IP: "mail"}, Ports: []v1.ServicePort{{Port: "smtp", As: 25}}, RouteWhen: v1.RouteWhenReady},
		{Name: "admin", Type: v1.ServiceHostPort, HostPort: &v1.HostPortSource{IP: "back"}, Ports: []v1.ServicePort{{Port: "admin"}}, RouteWhen: v1.RouteWhenRunning},
	}
	s.Status.Host, s.Status.SiloIP, s.Status.Phase = "metal-1", "10.64.2.7", "Running"
	meta.SetCondition(&s.Status.Conditions, meta.Condition{Type: "Ready", Status: meta.ConditionTrue, Reason: "ReadinessPassing"}, time.Now())
	ip := func(name, addr, holder string) *v1.IP {
		x := &v1.IP{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "mail"}, Spec: v1.IPSpec{Type: v1.IPTypeHost, HostAddress: name}}
		x.Status.Address, x.Status.Host = addr, "metal-1"
		if holder != "" {
			x.Status.Holder = &v1.IPHolder{Holder: "silo/mx", UID: holder}
		}
		return x
	}
	v := View{Silos: []*v1.Silo{s}, Hosts: []*v1.Host{h}, IPs: []*v1.IP{ip("mail", "51.38.10.21", "u-mx"), ip("back", "10.0.0.21", "u-mx")}}
	ask := func(name string, from Asker) string {
		a := Resolve(Question{Name: name, From: from, Namespace: "mail"}, v)
		var ips []string
		for _, x := range a.IPs {
			ips = append(ips, x.String())
		}
		return strings.Join(ips, " ")
	}
	for _, c := range []struct {
		name string
		from Asker
		want string
	}{
		{"smtp.mail.external.kevaso", FromHost, "51.38.10.21"},
		{"smtp.mail.internal.kevaso", FromHost, ""},
		{"smtp.mail.kevaso", FromOutside, "51.38.10.21"},
		{"admin.mail.internal.kevaso", FromHost, "10.0.0.21"},
		{"admin.mail.external.kevaso", FromHost, ""},
		{"admin.mail.kevaso", FromNetwork, "10.0.0.21"},
		{"smtp.mail.kevaso", FromSilo, "10.64.2.7"},
	} {
		if got := ask(c.name, c.from); got != c.want {
			t.Errorf("%s asks %s: %q, want %q", c.from, c.name, got, c.want)
		}
	}
	// Held by another silo: no address.
	v.IPs[0] = ip("mail", "51.38.10.21", "u-other")
	if got := ask("smtp.mail.external.kevaso", FromHost); got != "" {
		t.Errorf("another silo's IP answers: %q", got)
	}
	v.IPs[0] = ip("mail", "51.38.10.21", "u-mx")
	// Not ready: the ready service has no address, the running one still does.
	meta.SetCondition(&s.Status.Conditions, meta.Condition{Type: "Ready", Status: meta.ConditionFalse, Reason: "NotReady"}, time.Now())
	if got := ask("smtp.mail.external.kevaso", FromHost); got != "" {
		t.Errorf("a held service answers: %q", got)
	}
	if got := ask("admin.mail.internal.kevaso", FromHost); got != "10.0.0.21" {
		t.Errorf("the running service is held with the other: %q", got)
	}
}
