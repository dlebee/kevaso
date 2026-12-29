package admconfig

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	yaml "go.yaml.in/yaml/v3"

	"kevaso.com/core/api/client"
	"kevaso.com/core/internal/pki"
)

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestProxyFromClustersD(t *testing.T) {
	var warned strings.Builder
	old := warnProxy
	warnProxy = func(f string, a ...any) { fmt.Fprintf(&warned, f, a...) }
	t.Cleanup(func() { warnProxy = old })

	root := t.TempDir()
	t.Setenv(EnvHome, root)
	sock := filepath.Join(root, "kvoadm.sock")
	ca, err := pki.NewCA("home", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := client.Fingerprint(ca.PEM)
	other, _ := pki.NewCA("home", time.Now())
	otherFP, _ := client.Fingerprint(other.PEM)
	shared := func(name string) string {
		b, _ := yaml.Marshal(Shared{Cluster: name, Server: "https://192.0.2.1:6443", CA: string(ca.PEM)})
		return string(b)
	}
	for _, n := range []string{"home", "other", "bad", "twice", "unpinned", "wrongca"} {
		writeFile(t, filepath.Join(Dir(root, n), SharedFile), shared(n))
	}
	writeFile(t, filepath.Join(Dir(root, "noca"), SharedFile), "cluster: noca\n")
	d := filepath.Join(root, ProxyDir)
	writeFile(t, filepath.Join(d, "a.yaml"), fmt.Sprintf(`clusters:
  home: {ca: '%[2]s', proxy: {socket: '%[1]s', cluster: home-in-app}}
  bad: {ca: '%[2]s', proxy: {socket: relative.sock, cluster: bad}}
  twice: {ca: '%[2]s', proxy: {socket: '%[1]s', cluster: twice}}
  unpinned: {proxy: {socket: '%[1]s', cluster: unpinned}}
  wrongca: {ca: '%[3]s', proxy: {socket: '%[1]s', cluster: wrongca}}
  noca: {ca: '%[2]s', proxy: {socket: '%[1]s', cluster: noca}}
`, sock, fp, otherFP))
	writeFile(t, filepath.Join(d, "b.yaml"), fmt.Sprintf("clusters:\n  twice: {ca: '%s', proxy: {socket: '%s', cluster: twice}}\n", fp, sock))
	writeFile(t, filepath.Join(d, "shared.yaml"), fmt.Sprintf("clusters:\n  other: {ca: '%s', proxy: {socket: '%s', cluster: other}}\n", fp, sock))
	if err := os.Chmod(filepath.Join(d, "shared.yaml"), 0o666); err != nil { // others could write it
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(d, "broken.yaml"), "clusters: [")
	writeFile(t, filepath.Join(d, "extra.yaml"), "clusters: {}\ncertificate: /x\n")
	writeFile(t, filepath.Join(d, "skip.yaml.tmp"), "clusters: [")

	c, err := Load(root, "home")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Proxied() || c.Proxy().Socket != sock || c.Proxy().Cluster != "home-in-app" || c.ProxyFile() != filepath.Join(d, "a.yaml") {
		t.Fatalf("home: %+v %s", c.Proxy(), c.ProxyFile())
	}
	if cl, err := c.Client(); err != nil || cl.Token != nil || !strings.Contains(cl.BaseURL, "/clusters/home-in-app") {
		t.Fatalf("client: %v %v", cl, err)
	}
	if err := c.WriteCredentials([]byte("ca"), []byte("crt"), []byte("key")); err == nil {
		t.Fatal("an admin credential was written beside a proxy")
	}
	if _, err := os.Stat(c.File("admin.key")); err == nil {
		t.Fatal("admin.key was written")
	}
	if !strings.Contains(c.ErrSSHProxied().Error(), "a.yaml") {
		t.Fatalf("ssh: %v", c.ErrSSHProxied())
	}
	wants := []string{"broken.yaml", "extra.yaml"}
	if runtime.GOOS != "windows" { // there the access list is the folder's
		wants = append(wants, "shared.yaml: other accounts can write it")
	}
	for _, want := range wants {
		if !strings.Contains(warned.String(), want) {
			t.Errorf("no warning for %s:\n%s", want, warned.String())
		}
	}
	if strings.Contains(warned.String(), ".tmp") {
		t.Errorf("a file that is not .yaml was read:\n%s", warned.String())
	}

	if c, err := Load(root, "other"); err != nil || c.Proxied() {
		t.Fatalf("other: %v %v", c.Proxied(), err)
	}
	// A proxy that can't be used still counts as one: no fallback to a credential or to SSH.
	for name, want := range map[string]string{"bad": "not a full path", "twice": "both", "unpinned": "names no ca",
		"wrongca": "another cluster's", "noca": "no ca to check"} {
		c, err := Load(root, name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Client(); !c.Proxied() || err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(c.ErrSSHProxied().Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
