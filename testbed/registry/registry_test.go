package registry

import (
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// local listens here instead of on a worker (an SSH connection's far end).
type local struct{ addr string }

func (l *local) Listen(network, _ string) (net.Listener, error) {
	ln, err := net.Listen(network, "127.0.0.1:0")
	if err == nil {
		l.addr = ln.Addr().String()
	}
	return ln, err
}

// A program pushed as an image is pulled with the registry's user and password, through the
// tunnel too, and is refused without them.
func TestPushPullAndRefuse(t *testing.T) {
	r := Start(t)
	img, err := Image("hello", []byte("#!/bin/true\n"), "amd64")
	if err != nil {
		t.Fatal(err)
	}
	d, err := r.Push("kvt/hello", "test", img)
	if err != nil || !strings.HasPrefix(d, "sha256:") {
		t.Fatalf("push: %q %v", d, err)
	}
	tun := &local{}
	r.Tunnel(t, tun)
	for _, at := range []string{r.Addr, tun.addr} {
		ref, err := name.ParseReference(at+"/kvt/hello@"+d, name.Insecure)
		if err != nil {
			t.Fatal(err)
		}
		got, err := remote.Image(ref, remote.WithAuth(&authn.Basic{Username: r.User, Password: r.Password}))
		if err != nil {
			t.Fatalf("pull from %s: %v", at, err)
		}
		cf, err := got.ConfigFile()
		if err != nil || cf.Config.Entrypoint[0] != "/hello" || cf.Architecture != "amd64" || cf.Config.User != "65532:65532" {
			t.Fatalf("config %+v %v", cf, err)
		}
		if _, err := remote.Image(ref, remote.WithAuth(&authn.Basic{Username: r.User, Password: "wrong"})); err == nil || !strings.Contains(err.Error(), "401") && !strings.Contains(strings.ToLower(err.Error()), "unauthorized") {
			t.Fatalf("pull with a wrong password: %v", err)
		}
	}
	resp, err := http.Get("http://" + r.Addr + "/v2/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic ") {
		t.Fatalf("no credentials: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	if s := r.Secret("dev", "pull"); s.Spec.Server != Remote || s.Spec.Username != r.User || string(s.Spec.Data["password"]) != r.Password {
		t.Fatalf("secret %+v", s.Spec)
	}
}

// PushGoProgram builds a real program for linux and names it as a worker pulls it.
func TestPushGoProgram(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}
	r := Start(t)
	ref := r.PushGoProgram(t, "kvt/registry-example", "./testdata/waiter", "arm64")
	if !strings.HasPrefix(ref, Remote+"/kvt/registry-example@sha256:") {
		t.Fatalf("ref %s", ref)
	}
}
