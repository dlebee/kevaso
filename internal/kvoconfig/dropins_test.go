package kvoconfig

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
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

// A context with no name is refused (it would be the default for someone with none), a file other
// accounts could write is not read, and what is reported has nothing that drives a terminal.
func TestDropInsRefuse(t *testing.T) {
	warned := warnings(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	sock := filepath.Join(dir, "kvo.sock")
	write(t, filepath.Join(dir, DropInDir, "a.yaml"), "contexts:\n  '': { proxy: { socket: '"+sock+"', cluster: home } }\n  \"x\\e[31m\": { server: 'https://192.0.2.2', ca: /x }\n")
	write(t, filepath.Join(dir, DropInDir, "b.yaml"), "contexts:\n  ns: { proxy: { socket: '"+sock+"', cluster: home }, namespace: \"a\\nkvo: fake\" }\n  cl: { proxy: { socket: '"+sock+"', cluster: \"h\\e[2J\" } }\n")
	open := filepath.Join(dir, DropInDir, "open.yaml")
	write(t, open, "contexts:\n  open: { proxy: { socket: '"+sock+"', cluster: home } }\n")
	if err := os.Chmod(open, 0o666); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Contexts[""]; ok {
		t.Fatal("a context with no name was taken")
	}
	for _, n := range []string{"ns", "cl"} {
		if _, ok := c.Contexts[n]; ok {
			t.Errorf("context %s, with a line break or an escape in it, was taken", n)
		}
	}
	if runtime.GOOS != "windows" {
		if _, ok := c.Contexts["open"]; ok || !strings.Contains(warned.String(), "other accounts can write it") {
			t.Fatalf("a file others can write was read:\n%s", warned)
		}
	}
	if !strings.Contains(warned.String(), "has no name") {
		t.Errorf("no warning about the empty name:\n%s", warned)
	}
	if strings.Contains(warned.String(), "\x1b") {
		t.Errorf("an escape was printed: %q", warned)
	}
}

func TestPrintable(t *testing.T) {
	if got := Printable("a\x1b[31mb\r\x07\u202ec\x9b\nd\te\xff"); got != "a[31mbc\nd\te" {
		t.Fatalf("%q", got)
	}
}

func TestIgnoreConfigD(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	write(t, path, "ignore-config-d: true\n")
	write(t, filepath.Join(dir, DropInDir, "a.yaml"), "contexts:\n  x: { proxy: { socket: '"+filepath.Join(dir, "s")+"', cluster: home } }\n")
	c, err := Load(path)
	if err != nil || len(c.Contexts) != 0 {
		t.Fatalf("%+v %v", c.Contexts, err)
	}
}

// A FIFO in config.d never blocks kvo; a file too large is refused; a file name with a newline
// can't add a line to what kvo says.
func TestDropInFilesAreReadSafely(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("FIFOs")
	}
	warned := warnings(t)
	dir := t.TempDir()
	d := filepath.Join(dir, DropInDir)
	write(t, filepath.Join(d, "big.yaml"), "contexts: {}\n"+strings.Repeat("#", maxOwnFile))
	write(t, filepath.Join(d, "x\nkvo: fake line.yaml"), "contexts: [")
	if err := mkfifo(filepath.Join(d, "pipe.yaml")); err != nil {
		t.Skip(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := Load(filepath.Join(dir, "config.yaml")); err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a FIFO in config.d blocked kvo")
	}
	for _, want := range []string{"pipe.yaml: not a regular file", "big.yaml: larger than"} {
		if !strings.Contains(warned.String(), want) {
			t.Errorf("no %q in:\n%s", want, warned)
		}
	}
	if got := OneLine("a\nkvo: fake\tline"); got != "a kvo: fake line" {
		t.Errorf("OneLine: %q", got)
	}
}
