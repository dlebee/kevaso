// Package registry is an OCI registry for end-to-end tests, in the test's own process
// (go-containerregistry's pkg/registry, in memory), behind basic auth: nothing to publish, no
// registry to run. A test builds an image from a Go program (PushGoProgram), opens a reverse SSH
// tunnel to it on each worker's loopback (Tunnel), so the worker's container runtime pulls from
// 127.0.0.1:5000 over plain HTTP with no host configuration (loopback is always trusted), and
// gives silos a pull secret (Secret). A silo with the right secret pulls; one without is refused.
//
//	reg := registry.Start(t)
//	ref := reg.PushGoProgram(t, "kevaso-operator-session", "./examples/operator-session/cmd/kevaso-operator-session", "amd64")
//	reg.Tunnel(t, sshClientOfWorker)                    // on each worker: 127.0.0.1:5000 → reg
//	kvo create secret … from reg.Secret(namespace, name)  // spec.pull.secrets: [name]
//	image: ref                                          // 127.0.0.1:5000/kevaso-operator-session@sha256:…
package registry

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	ggcrregistry "github.com/google/go-containerregistry/pkg/registry"
	gv1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// Remote is where a worker sees the registry, through its tunnel.
const Remote = "127.0.0.1:5000"

// Registry is a running in-memory registry.
type Registry struct {
	Addr     string // where this process reaches it, 127.0.0.1:PORT
	User     string
	Password string
	l        net.Listener
}

// Start runs a registry with a fresh user and password until the test ends.
func Start(t testing.TB) *Registry {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &Registry{Addr: l.Addr().String(), User: "kvt-" + random(t, 4), Password: random(t, 16), l: l}
	srv := &http.Server{Handler: r.auth(ggcrregistry.New(ggcrregistry.Logger(log.New(io.Discard, "", 0)))), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return r
}

// auth refuses a request without the registry's user and password, as a private registry does.
func (r *Registry) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		u, p, ok := req.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(u), []byte(r.User)) != 1 || subtle.ConstantTimeCompare([]byte(p), []byte(r.Password)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="kevaso-test-registry"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, req)
	})
}

func random(t testing.TB, n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// PushGoProgram builds the Go program pkg (a package path or ./dir, built in the current module)
// for linux/arch, statically, and pushes it as repo: one layer holding /PROGRAM, its entrypoint,
// running as the nonroot user 65532. It returns the image as a worker names it, by digest
// (Remote/repo@sha256:…).
func (r *Registry) PushGoProgram(t testing.TB, repo, pkg, arch string) string {
	t.Helper()
	dir := t.TempDir()
	prog := filepath.Base(repo)
	bin := filepath.Join(dir, prog)
	cmd := exec.Command("go", "build", "-trimpath", "-o", bin, pkg)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s for linux/%s: %v\n%s", pkg, arch, err, out)
	}
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	img, err := Image(prog, b, arch)
	if err != nil {
		t.Fatal(err)
	}
	d, err := r.Push(repo, "test", img)
	if err != nil {
		t.Fatal(err)
	}
	return Remote + "/" + repo + "@" + d
}

// Image is a one-layer image holding program at /NAME, its entrypoint, for linux/arch.
func Image(name string, program []byte, arch string) (gv1.Image, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(program)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(program); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(buf.Bytes())), nil })
	if err != nil {
		return nil, err
	}
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		return nil, err
	}
	cf, err := img.ConfigFile()
	if err != nil {
		return nil, err
	}
	cf = cf.DeepCopy()
	cf.OS, cf.Architecture = "linux", arch
	cf.Config.Entrypoint = []string{"/" + name}
	cf.Config.User = "65532:65532"
	return mutate.ConfigFile(img, cf)
}

// Push puts img in the registry as repo:tag and returns its digest.
func (r *Registry) Push(repo, tag string, img gv1.Image) (string, error) {
	ref, err := name.ParseReference(r.Addr+"/"+repo+":"+tag, name.Insecure)
	if err != nil {
		return "", err
	}
	if err := remote.Write(ref, img, remote.WithAuth(&authn.Basic{Username: r.User, Password: r.Password})); err != nil {
		return "", fmt.Errorf("push %s: %w", ref, err)
	}
	d, err := img.Digest()
	if err != nil {
		return "", err
	}
	return d.String(), nil
}

// Secret is a pull secret for the registry as workers see it (Remote), for spec.pull.secrets.
func (r *Registry) Secret(namespace, secretName string) *v1.Secret {
	return &v1.Secret{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Secret"},
		ObjectMeta: meta.ObjectMeta{Name: secretName, Namespace: namespace},
		Spec: v1.SecretSpec{Type: v1.SecretRegistry, Server: Remote, Username: r.User,
			Data: map[string][]byte{v1.PasswordKey: []byte(r.Password)}}}
}

// Listener listens on the far end of an SSH connection: *ssh.Client is one (Listen, remote
// forwarding).
type Listener interface {
	Listen(network, addr string) (net.Listener, error)
}

// Tunnel makes the registry the worker's 127.0.0.1:5000 (Remote) until the test ends, through a
// reverse forward on its SSH connection: each connection there is joined to the registry here.
func (r *Registry) Tunnel(t testing.TB, ssh Listener) {
	t.Helper()
	l, err := ssh.Listen("tcp", Remote)
	if err != nil {
		t.Fatalf("listening on the worker's %s (sshd's AllowTcpForwarding, or something else there?): %v", Remote, err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go r.join(c)
		}
	}()
}

func (r *Registry) join(c net.Conn) {
	defer func() { _ = c.Close() }()
	up, err := net.Dial("tcp", r.Addr)
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}
