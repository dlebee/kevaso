//go:build tartlive

package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/hostexec"
	"kevaso.com/core/builtin/kri/tart"
	"kevaso.com/core/internal/gate"
	"kevaso.com/core/sdk/kri"
)

// TestLiveMacSilo is what a Mac does for a macOS silo's secrets and local endpoint, against the
// real Tart and a real macOS guest (as root, as kevasod runs; Tart as TART_USER):
//
//		sudo TART_TEST_IMAGE=ghcr.io/cirruslabs/macos-tahoe-base:latest TART_USER=$USER ./agent.test -test.run TestLiveMacSilo -test.v
//
//	  - file, once and env go on a RAM disk in the guest (and nowhere on its disk);
//	  - the guest reaches the endpoint at 169.254.42.1 through softnet (an alias on its bridge), and
//	    the endpoint knows it by its address there;
//	  - the egress proxy at 169.254.42.1:3128 takes the three forms, for that silo.
func TestLiveMacSilo(t *testing.T) {
	image := os.Getenv("TART_TEST_IMAGE")
	if image == "" {
		t.Skip("set TART_TEST_IMAGE to a pulled macOS image (and run as root, TART_USER the Mac's user)")
	}
	hostexec.SetCommandParent(t.TempDir())
	r := &tart.Runtime{Host: hostexec.Local{}, StateDir: t.TempDir(), RunAs: os.Getenv("TART_USER"), Softnet: true, PullWait: time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	if err := r.Install(ctx, func(s string) { t.Log(s) }); err != nil {
		t.Fatal(err)
	}
	id := kri.ID{Namespace: "live", Name: "mac", UID: "tlive" + strconv.FormatInt(time.Now().Unix()%100000, 10)}
	if err := r.Create(ctx, kri.Spec{ID: id, Image: image, CPUMilli: 4000, Memory: 8 << 30}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Delete(context.Background(), id); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	if err := r.Start(ctx, id); err != nil {
		t.Fatal(err)
	}
	in := func(script string) string {
		var out bytes.Buffer
		_, _ = r.Exec(ctx, id, kri.ExecRequest{Command: []string{"sh", "-c", script}, Stdout: &out, Stderr: &out})
		return strings.TrimSpace(out.String())
	}

	// Secrets: file, once and env, on the guest's RAM disk.
	f := client.Delivery{Name: "tls", Key: "crt", Mode: v1.DeliverFile, Path: v1.TartRoot + "/secrets/tls/crt", Version: 1, Value: []byte("CRT-live")}
	o := client.Delivery{Name: "seed", Key: "v", Mode: v1.DeliverOnce, Path: v1.TartRoot + "/secrets/seed/v", Version: 1, Value: []byte("ONCE-live")}
	e := client.Delivery{Name: "db", Key: "pw", Mode: v1.DeliverEnv, Env: "DB_PW", Version: 1, Value: []byte("pw-live")}
	note, err := (&Agent{}).writeDeliveries(ctx, r, id, v1.TartRoot, []client.Delivery{f, o, e}, values(f, o, e))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("delivered: %s", note)
	if got := in("cat " + f.Path); got != "CRT-live" {
		t.Errorf("file: %q", got)
	}
	if got := in(`hdiutil info | awk '/^image-path/ {ram = ($3 ~ /^ram:/)} ram && $NF == "` + v1.TartRoot + `" {print "ram"}'`); got != "ram" {
		t.Errorf("%s isn't a RAM disk in the guest: %q", v1.TartRoot, got)
	}
	if got := in("cat " + o.Path); got != "ONCE-live" {
		t.Errorf("once, first read: %q", got)
	}
	time.Sleep(time.Second)
	if got := in("test -e " + o.Path + " && echo there || echo gone"); got != "gone" {
		t.Errorf("once, after its first read: %q", got)
	}
	if got := in(`zsh -l -c 'echo "<$DB_PW>"'`); got != "<pw-live>" {
		t.Errorf("env in a login shell: %q", got)
	}
	if got := in("grep -rl pw-live /Users /private/var/tmp 2>/dev/null | head -3"); got != "" {
		t.Errorf("the env value on the guest's disk: %q", got)
	}

	// The endpoint and the proxy at 169.254.42.1, the guest known by its address.
	addr, err := r.LocalAddress(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the guest is %s on the Mac's NAT", addr)
	ep := &Endpoint{}
	ep.Register(netip.MustParseAddr(addr), id)
	ep.Proxy = func(w http.ResponseWriter, r *http.Request, got kri.ID, host string) {
		_, _ = fmt.Fprintf(w, "proxied %s/%s %s%s", got.Namespace, got.Name, host, r.URL.Path)
	}
	go ep.ServeEndpoint(ctx, net.JoinHostPort(v1.EndpointAddress, strconv.Itoa(v1.EndpointPort)))
	go ep.ServeProxy(ctx, net.JoinHostPort(v1.ProxyAddress, strconv.Itoa(v1.ProxyPort)))
	time.Sleep(time.Second)
	// Known, so the endpoint answers it (and asks for its header): not "no Kevaso endpoint".
	if got := in("curl -s -m 10 http://169.254.42.1/v1/secrets/x/y"); !strings.Contains(got, "Kevaso-Local") {
		t.Errorf("the endpoint, from the guest: %q", got)
	} else {
		t.Logf("the endpoint, from the guest: %s", got)
	}
	want := "proxied live/mac api.example.com/v1/models"
	for what, cmd := range map[string]string{
		"forward proxy": "curl -s -m 10 -x http://169.254.42.1:3128 http://api.example.com/v1/models",
		"base URL":      "curl -s -m 10 http://169.254.42.1:3128/proxy/api.example.com/v1/models",
		"Host header":   "curl -s -m 10 -H 'Host: api.example.com' http://169.254.42.1:3128/v1/models",
		"port 80 path":  "curl -s -m 10 -H 'Kevaso-Local: 1' http://169.254.42.1/proxy/api.example.com/v1/models",
	} {
		if got := in(cmd); got != want {
			t.Errorf("%s: %q", what, got)
		} else {
			t.Logf("%s: %s", what, got)
		}
	}
}

// TestLiveMacGate is a Mac's egress gate for a macOS guest, against the real pf and guest:
//
//   - intercept: the guest's own HTTPS to its intercept host goes, through pf's rdr, to the gate,
//     which reads the original destination back from pf (DIOCNATLOOK), ends TLS with the silo's
//     CA (trusted in the guest's System keychain by the agent's script) and adds the header;
//   - a silo an EgressPolicy selects: a name or address its rules don't list is refused, its
//     resolver still answers.
//
// The pf anchor is flushed and the VM deleted at the end.
func TestLiveMacGate(t *testing.T) {
	image := os.Getenv("TART_TEST_IMAGE")
	if image == "" {
		t.Skip("set TART_TEST_IMAGE to a pulled macOS image (and run as root, TART_USER the Mac's user)")
	}
	hostexec.SetCommandParent(t.TempDir())
	r := &tart.Runtime{Host: hostexec.Local{}, StateDir: t.TempDir(), RunAs: os.Getenv("TART_USER"), Softnet: true, PullWait: time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	if err := r.Install(ctx, func(string) {}); err != nil {
		t.Fatal(err)
	}
	id := kri.ID{Namespace: "live", Name: "gate", UID: "tgate" + strconv.FormatInt(time.Now().Unix()%100000, 10)}
	if err := r.Create(ctx, kri.Spec{ID: id, Image: image, CPUMilli: 4000, Memory: 8 << 30}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = r.ApplyPF(context.Background(), "")
		if err := r.Delete(context.Background(), id); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	if err := r.Start(ctx, id); err != nil {
		t.Fatal(err)
	}
	in := func(script string) string {
		var out bytes.Buffer
		_, _ = r.Exec(ctx, id, kri.ExecRequest{Command: []string{"sh", "-c", script}, Stdout: &out, Stderr: &out})
		return strings.TrimSpace(out.String())
	}
	addr, err := r.LocalAddress(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr(addr)
	iface, resolver, err := r.Bridge(ctx, ip)
	if err != nil {
		t.Fatal(err)
	}

	// "The internet": a TLS server for example.com that says which Authorization it got.
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "auth=%s", r.Header.Get("Authorization"))
	}))
	up.StartTLS()
	defer up.Close()
	roots := x509.NewCertPool()
	roots.AddCert(up.Certificate())

	silo := &v1.Silo{ObjectMeta: meta.ObjectMeta{Namespace: "live", Name: "gate", UID: id.UID},
		Spec: v1.SiloSpec{Runtime: v1.RuntimeTart, Secrets: []v1.SiloSecret{{Name: "gh", Key: "token", Deliver: v1.DeliverIntercept, To: &v1.InjectTarget{Host: "example.com"}}}}}
	var policies []*v1.EgressPolicy
	cas := &gate.SiloCAs{Dir: t.TempDir()}
	g := &gate.Gate{
		CAs: cas,
		Silo: func(a netip.Addr) (gate.Policy, bool) {
			return gate.PolicyFor(silo, policies), a.Unmap() == ip
		},
		Injections: func(context.Context, string, string) (map[string][]gate.Injection, error) {
			return map[string][]gate.Injection{"example.com": {{Header: "Authorization", Value: "Bearer live-gate", Secret: "gh"}}}, nil
		},
		OrigDst: gate.OriginalDst,
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.215.14")}, nil
		},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if h, _, _ := net.SplitHostPort(addr); h == "93.184.215.14" { // example.com: the test's own server
				addr = up.Listener.Addr().String()
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
		Upstream: roots,
		Log:      func(f string, a ...any) { t.Logf("gate: "+f, a...) },
	}
	l, err := net.Listen("tcp4", "127.0.0.1:15001")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = g.Serve(ctx, l) }()
	load := func(restricted bool, egress []v1.ParsedEgress) {
		t.Helper()
		p := tart.PFSilo{Key: "live/gate", Iface: iface, IP: ip, Resolver: resolver, Restricted: restricted, Egress: egress,
			GatePorts: gate.PolicyFor(silo, policies).Ports()}
		if err := r.ApplyPF(ctx, tart.PFRules([]tart.PFSilo{p}, 15001)); err != nil {
			t.Fatal(err)
		}
	}

	// The silo's CA in the guest's trust store, as the agent puts it there.
	bundle, err := cas.Bundle(id.UID, silo.Spec.InterceptHosts())
	if err != nil {
		t.Fatal(err)
	}
	how, err := execAsRoot(ctx, r, id, true, bundle, caScript, caHash(bundle))
	if err != nil {
		t.Fatalf("the CA into the guest: %v", err)
	}
	t.Logf("CA in the guest: %q", how)

	load(false, nil)
	if got := in("curl -s -m 10 https://example.com/"); got != "auth=Bearer live-gate" {
		t.Errorf("intercept from the guest: %q", got)
	} else {
		t.Log("intercept: the guest's own HTTPS got the header, through pf and the gate")
	}
	if got := in("curl -s -m 10 -o /dev/null -w '%{http_code}' https://www.apple.com/"); got == "000" {
		t.Errorf("no policy selects it: another host should pass: %q", got)
	} else {
		t.Logf("no policy: another host passes (%s)", got)
	}

	// Selected by a policy that lists one address: names and other addresses refused, DNS answers.
	rule := v1.EgressRule{To: "1.1.1.1/32", Ports: []string{"443"}, Protocols: []string{"tcp"}}
	policies = []*v1.EgressPolicy{{ObjectMeta: meta.ObjectMeta{Namespace: "live", Name: "closed"}, Spec: v1.EgressPolicySpec{Egress: []v1.EgressRule{rule}}}}
	pe, err := rule.Parse()
	if err != nil {
		t.Fatal(err)
	}
	load(true, []v1.ParsedEgress{pe})
	if got := in("curl -s -m 8 -o /dev/null -w '%{http_code}' https://www.apple.com/"); got != "000" {
		t.Errorf("selected: a name no rule lists answered: %q", got)
	} else {
		t.Log("selected: a name no rule lists is refused")
	}
	if got := in("curl -s -m 8 -o /dev/null -w '%{http_code}' http://8.8.8.8/"); got != "000" {
		t.Errorf("selected: an address no rule lists answered: %q", got)
	}
	if got := in("curl -s -m 10 https://example.com/"); got != "auth=Bearer live-gate" {
		t.Errorf("selected: its own intercept host: %q", got)
	}
	if got := in("dscacheutil -q host -a name www.apple.com | grep -c ip_address"); got == "0" || got == "" {
		t.Errorf("selected: its resolver: %q", got)
	}
	if got := in("curl -s -m 8 -o /dev/null -w '%{http_code}' https://1.1.1.1/"); got == "000" {
		t.Errorf("selected: the address its rule lists: %q", got)
	} else {
		t.Logf("selected: the address its rule lists answers (%s)", got)
	}
}
