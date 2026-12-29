package kvoconfig

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func warnings(t *testing.T) *strings.Builder {
	t.Helper()
	old, out := warnFile, &strings.Builder{}
	warnFile = func(f string, a ...any) { fmt.Fprintf(out, f, a...) }
	t.Cleanup(func() { warnFile = old })
	return out
}

func TestDropIns(t *testing.T) {
	warned := warnings(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	sock := filepath.Join(dir, "kvo.sock") // a full path on every OS
	own := "current-context: mine\ncontexts:\n    mine:\n        server: https://192.0.2.1:6443\n        ca: /ca\n"
	write(t, path, own)
	write(t, filepath.Join(dir, DropInDir, "work.yaml"), fmt.Sprintf(`
current-context: work/home
contexts:
  work/home: { proxy: { socket: '%[1]s', cluster: home }, namespace: a }
  mine: { proxy: { socket: '%[1]s', cluster: home } }
  half: { proxy: { socket: '%[1]s' } }
  relative: { proxy: { socket: kvo.sock, cluster: home } }
  both: { proxy: { socket: '%[1]s', cluster: home }, server: 'https://192.0.2.2', ca: /x }
  direct: { server: 'https://192.0.2.2', ca: /x }
`, sock))
	write(t, filepath.Join(dir, DropInDir, "zz.yaml"), "contexts:\n  work/home: { proxy: { socket: '"+sock+"', cluster: other } }\n")
	write(t, filepath.Join(dir, DropInDir, "broken.yaml"), "contexts: [")
	write(t, filepath.Join(dir, DropInDir, "work.yaml.tmp"), "contexts: [")

	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Contexts) != 2 || c.CurrentContext != "mine" || c.Contexts["mine"].Proxied() {
		t.Fatalf("contexts: %+v", c)
	}
	if h := c.Contexts["work/home"]; h.Proxy == nil || h.Proxy.Socket != sock || h.Proxy.Cluster != "home" || h.Namespace != "a" {
		t.Fatalf("work/home: %+v", h)
	}
	for _, want := range []string{`"mine" of`, `"half" of`, `"relative" of`, `"both" of`, `"direct" of`, "zz.yaml", "broken.yaml"} {
		if !strings.Contains(warned.String(), want) {
			t.Errorf("no warning about %s in:\n%s", want, warned)
		}
	}
	if strings.Contains(warned.String(), ".tmp") {
		t.Errorf("a file that is not .yaml was read:\n%s", warned)
	}

	// Choosing one and its namespace is kept in the config; the context itself stays in its own file.
	c.CurrentContext = "work/home"
	c.SetNamespace("work/home", "b")
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "kvo.sock") {
		t.Fatalf("a context from %s was saved to the config:\n%s", DropInDir, raw)
	}
	if c, err = Load(path); err != nil || c.Contexts["work/home"].Namespace != "b" {
		t.Fatalf("after ns: %+v %v", c, err)
	}

	// The program takes its file away: no other context takes its place.
	if err := os.RemoveAll(filepath.Join(dir, DropInDir)); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Client(path, ""); err == nil || !strings.Contains(err.Error(), `"work/home"`) {
		t.Fatalf("a current context that is gone: %v", err)
	}
}

func TestProxiedContextHasNoCredential(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "kvo.sock")
	c := Config{CurrentContext: "a", Contexts: map[string]Context{
		"a": {Proxy: &Proxy{Socket: sock, Cluster: "home"}},
		"b": {Proxy: &Proxy{Socket: sock, Cluster: "home"}, Login: true},
	}}
	cl, _, err := c.Client(filepath.Join(dir, "config.yaml"), "")
	if err != nil || cl.Token != nil {
		t.Fatalf("client: token %v, %v", cl != nil && cl.Token != nil, err)
	}
	if _, _, err := c.Client(filepath.Join(dir, "config.yaml"), "b"); err == nil {
		t.Fatal("a proxied context with a login was accepted")
	}
	if _, _, err := c.AccessToken(t.Context(), filepath.Join(dir, "config.yaml"), "a"); err == nil || !strings.Contains(err.Error(), "proxied") {
		t.Fatalf("a token for a plugin: %v", err)
	}
	if _, err := os.ReadDir(dir); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
		t.Fatalf("files were made: %v", left)
	}
}
