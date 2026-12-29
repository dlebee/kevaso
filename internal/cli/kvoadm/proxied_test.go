package kvoadm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	yaml "go.yaml.in/yaml/v3"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/admconfig"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/store"
)

// fakeProxy is a program that holds a sign-in to the cluster at upstream, as ADR 0016 says: it
// answers on a Unix socket for /clusters/home/…, and says for itself when it is locked.
type fakeProxy struct {
	sock     string
	locked   atomic.Bool
	withAuth atomic.Int32 // requests that carried a credential of the caller's
}

func newFakeProxy(t *testing.T, upstream string) *fakeProxy {
	t.Helper()
	short, err := os.MkdirTemp("", "kp") // a socket's path has to be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	p := &fakeProxy{sock: filepath.Join(short, "s")}
	up, _ := url.Parse(upstream)
	rp := httputil.NewSingleHostReverseProxy(up)
	ln, err := net.Listen("unix", p.sock)
	if err != nil {
		t.Fatal(err)
	}
	s := &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			p.withAuth.Add(1)
		}
		if p.locked.Load() {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(client.HeaderProxyAnswer, client.ReasonProxyLocked)
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(client.Error{Code: 503, Reason: client.ReasonProxyLocked, Message: "the test vault is locked"})
			return
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/clusters/home/")
		if !ok {
			w.Header().Set(client.HeaderProxyAnswer, client.ReasonProxyUnknownCluster)
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(client.Error{Code: 404, Reason: client.ReasonProxyUnknownCluster, Message: "no such cluster here"})
			return
		}
		r.URL.Path = "/" + rest
		rp.ServeHTTP(w, r)
	})}}
	s.Start()
	t.Cleanup(s.Close)
	return p
}

// A cluster whose admin sign-in another program holds: kvoadm sends what goes to the control plane
// through its socket with no credential, runs kvo through it too, and logs in to no machine.
func TestProxiedAdmin(t *testing.T) {
	ctx := context.Background()
	srv, _ := apiserver.New(store.NewMemory(0), clock.Real{})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	if err := client.New(ts.URL).Create(ctx, &v1.Host{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Host"}, ObjectMeta: meta.ObjectMeta{Name: "home1"},
		Spec: v1.HostSpec{InternalIP: "10.0.0.1", Components: v1.HostComponents{Worker: &v1.WorkerSpec{}}}}); err != nil {
		t.Fatal(err)
	}
	p := newFakeProxy(t, ts.URL)

	home := t.TempDir()
	t.Setenv("KVOADM_HOME", home)
	for _, k := range []string{"KVOADM_CLUSTER", "KVOADM_CLUSTER_DIR", "KVO_TOKEN", "KVO_SERVER"} {
		t.Setenv(k, "")
	}
	t.Chdir(t.TempDir()) // no cluster.yaml found from here
	dir := filepath.Join(home, "clusters", "home")
	ca, err := pki.NewCA("home", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := client.Fingerprint(ca.PEM)
	shared, _ := yaml.Marshal(admconfig.Shared{Cluster: "home", Server: "https://192.0.2.1:6443", CA: string(ca.PEM),
		Hosts: map[string]admconfig.SharedHost{"home1": {Role: admconfig.RoleWorker, Addresses: []string{"root@192.0.2.9:22"}, HostKey: "SHA256:x"}}})
	files := map[string]string{
		filepath.Join(dir, "cluster.yaml"):            string(shared),
		filepath.Join(dir, "local.yaml"):              "admin: bob\n",
		filepath.Join(home, "clusters.d", "app.yaml"): "clusters:\n  home:\n    dir: '" + dir + "'\n    ca: " + fp + "\n    proxy:\n      socket: '" + p.sock + "'\n      cluster: home\n",
	}
	for f, text := range files {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (int, string, string) {
		var out, errs bytes.Buffer
		code := Run(ctx, args, strings.NewReader(""), &out, &errs)
		return code, out.String(), errs.String()
	}

	if code, out, errs := run("host", "list"); code != 0 || !strings.Contains(out, "home1") {
		t.Fatalf("host list: %d %s %s", code, out, errs)
	}
	if code, out, errs := run("kvo", "get", "hosts"); code != 0 || !strings.Contains(out, "home1") {
		t.Fatalf("kvoadm kvo get hosts: %d %s %s", code, out, errs)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "kvo-admin.yaml")); !strings.Contains(string(raw), p.sock) || strings.Contains(string(raw), "certificate") {
		t.Fatalf("kvo-admin.yaml:\n%s", raw)
	}
	// What the proxy says for itself is said as it is.
	p.locked.Store(true)
	if code, _, errs := run("host", "list"); code == 0 || !strings.Contains(errs, "the test vault is locked") || strings.Contains(errs, "ProxyLocked (503)") {
		t.Fatalf("locked: %d %s", code, errs)
	}
	p.locked.Store(false)

	// SSH never goes through a proxy: refused before any machine is tried, also when the folder is
	// picked with --cluster among several, or another is named in the environment.
	other := filepath.Join(home, "clusters", "other")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "cluster.yaml"), []byte("cluster: other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KVOADM_CLUSTER", "other")
	for _, args := range [][]string{{"reset", "home1", "--yes", "--cluster", "home"}, {"admins", "sync", "--cluster", "home"},
		{"users", "resign", "home1", "--name", "bob", "--cluster", "home"}, {"host", "reconnect", "home1", "--cluster", "home"}} {
		code, _, errs := run(args...)
		if code == 0 || !strings.Contains(errs, "doesn't log in to machines over SSH through one") {
			t.Errorf("%v: %d %s", args, code, errs)
		}
	}
	// What upgrade and admins sync dial with refuses on the folder it is given, whatever the
	// environment names.
	kc, err := admconfig.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := dialHostAt(ctx, kc, &v1.Host{ObjectMeta: meta.ObjectMeta{Name: "home1"}}, InitOptions{}, strings.NewReader(""), io.Discard); err == nil ||
		!strings.Contains(err.Error(), "over SSH through one") {
		t.Errorf("dialHostAt: %v", err)
	}
	t.Setenv("KVOADM_CLUSTER", "")
	if raw, _ := os.ReadFile(filepath.Join(dir, "kvo-admin.yaml")); !strings.Contains(string(raw), "ignore-config-d: true") {
		t.Errorf("kvo-admin.yaml reads the folder's config.d:\n%s", raw)
	}
	if p.withAuth.Load() != 0 {
		t.Errorf("%d requests carried a credential to the proxy", p.withAuth.Load())
	}

	// A proxy and a credential of the folder's own: neither is picked.
	if err := os.WriteFile(filepath.Join(dir, "local.yaml"), []byte("admin: bob\ncertificate: admin.crt\nkey: admin.key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run("host", "list", "--cluster", "home"); code == 0 || !strings.Contains(errs, "keep one") {
		t.Fatalf("both: %d %s", code, errs)
	}

	// A folder that is found but can't be loaded never counts as "no folder" for SSH.
	if err := os.WriteFile(filepath.Join(dir, "cluster.yaml"), []byte("cluster: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(key, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"reset", "root@192.0.2.9", "--ssh-key", key, "--yes", "--cluster", "home"},
		{"host", "trust-control-plane", "root@192.0.2.9", "--ssh-key", key, "--cluster", "home"}} {
		if code, _, errs := run(args...); code == 0 || !strings.Contains(errs, "can't be read") {
			t.Errorf("%v with a broken cluster.yaml: %d %s", args, code, errs)
		}
	}

	// A folder kvoadm finds only from where it runs (a repository's), with a merge conflict in its
	// cluster.yaml: Locate can't see it, but clusters.d names it, so SSH stays refused.
	repo := filepath.Join(t.TempDir(), "infra")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "cluster.yaml"), []byte("<<<<<<< HEAD\ncluster: home\n=======\ncluster: prod\n>>>>>>> x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "clusters.d", "app.yaml"), []byte("clusters:\n  home:\n    dir: '"+repo+"'\n    ca: "+fp+"\n    proxy:\n      socket: '"+p.sock+"'\n      cluster: home\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(repo)
	if code, _, errs := run("reset", "root@192.0.2.9", "--ssh-key", key, "--yes"); code == 0 || !strings.Contains(errs, "names it as a proxied folder") {
		t.Errorf("a conflicted cluster.yaml found from the current directory: %d %s", code, errs)
	}
}

// Run from a proxied folder that doesn't load, with one healthy folder in ~/.kevaso/clusters: that
// one would load in its place, so SSH is refused; naming a cluster acts on that cluster as asked.
func TestProxiedFolderThatDoesntLoadIsNotReplaced(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KVOADM_HOME", home)
	for _, k := range []string{"KVOADM_CLUSTER", "KVOADM_CLUSTER_DIR"} {
		t.Setenv(k, "")
	}
	ca, err := pki.NewCA("home", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := client.Fingerprint(ca.PEM)
	lab, _ := yaml.Marshal(admconfig.Shared{Cluster: "lab", Server: "https://192.0.2.1:6443", CA: string(ca.PEM)})
	repo := filepath.Join(t.TempDir(), "infra")
	key := filepath.Join(t.TempDir(), "id")
	for f, text := range map[string]string{
		filepath.Join(home, "clusters", "lab", "cluster.yaml"): string(lab),
		filepath.Join(repo, "cluster.yaml"):                    "<<<<<<< HEAD\ncluster: home\n=======\ncluster: prod\n>>>>>>> x\n",
		filepath.Join(home, "clusters.d", "app.yaml"):          "clusters:\n  home:\n    dir: '" + repo + "'\n    ca: " + fp + "\n    proxy:\n      socket: /nowhere/s\n      cluster: home\n",
		key: "not a key",
	} {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(repo)
	run := func(args ...string) (int, string) {
		var out, errs bytes.Buffer
		code := Run(context.Background(), args, strings.NewReader(""), &out, &errs)
		return code, errs.String()
	}
	if code, errs := run("reset", "root@192.0.2.9", "--ssh-key", key, "--yes", "--ssh-wait", "0"); code == 0 || !strings.Contains(errs, "kvoadm would act on") {
		t.Errorf("another folder loaded in its place: %d %s", code, errs)
	}
	if _, errs := run("reset", "root@192.0.2.9", "--ssh-key", key, "--yes", "--ssh-wait", "0", "--cluster", "lab"); strings.Contains(errs, "proxied") {
		t.Errorf("--cluster lab from inside the folder: %s", errs)
	}
}
