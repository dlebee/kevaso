package admconfig

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	writeFile(t, filepath.Join(Dir(root, "home"), SharedFile), "cluster: home\nserver: https://192.0.2.1:6443\n")
	writeFile(t, filepath.Join(Dir(root, "other"), SharedFile), "cluster: other\n")
	writeFile(t, filepath.Join(Dir(root, "bad"), SharedFile), "cluster: bad\n")
	writeFile(t, filepath.Join(Dir(root, "twice"), SharedFile), "cluster: twice\n")
	d := filepath.Join(root, ProxyDir)
	writeFile(t, filepath.Join(d, "a.yaml"), fmt.Sprintf(`clusters:
  home: {proxy: {socket: '%[1]s', cluster: home-in-app}}
  bad: {proxy: {socket: relative.sock, cluster: bad}}
  twice: {proxy: {socket: '%[1]s', cluster: twice}}
`, sock))
	writeFile(t, filepath.Join(d, "b.yaml"), fmt.Sprintf("clusters:\n  twice: {proxy: {socket: '%s', cluster: twice}}\n", sock))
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
	for _, want := range []string{"broken.yaml", "extra.yaml"} {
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
	for name, want := range map[string]string{"bad": "not a full path", "twice": "both"} {
		c, err := Load(root, name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Client(); !c.Proxied() || err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(c.ErrSSHProxied().Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
