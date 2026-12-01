//go:build tartlive

package agent

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/hostexec"
	"kevaso.com/core/builtin/kri/tart"
	"kevaso.com/core/sdk/kri"
)

// TestLiveMacSilo is what a Mac does for a macOS silo's secrets and local endpoint, against the
// real Tart and a real macOS guest (as root, as kevasod runs; Tart as TART_USER):
//
//	sudo TART_TEST_IMAGE=ghcr.io/cirruslabs/macos-tahoe-base:latest TART_USER=$USER ./agent.test -test.run TestLiveMacSilo -test.v
//
//   - file, once and env go on a RAM disk in the guest (and nowhere on its disk);
//   - the guest reaches the endpoint at 169.254.42.1 through softnet (an alias on its bridge), and
//     the endpoint knows it by its address there;
//   - the egress proxy at 169.254.42.1:3128 takes the three forms, for that silo.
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
