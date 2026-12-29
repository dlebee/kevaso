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

type proxyFixture struct {
	root, sock string
	ca, other  *pki.CA
	fp         string
}

func newProxyFixture(t *testing.T) *proxyFixture {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvHome, root)
	f := &proxyFixture{root: root, sock: filepath.Join(root, "kvoadm.sock")}
	if f.ca, err = pki.NewCA("home", time.Now()); err != nil {
		t.Fatal(err)
	}
	f.other, _ = pki.NewCA("prod", time.Now())
	f.fp, _ = client.Fingerprint(f.ca.PEM)
	return f
}

func (f *proxyFixture) folder(t *testing.T, name, cluster string, ca *pki.CA) string {
	t.Helper()
	s := Shared{Cluster: cluster, Server: "https://192.0.2.1:6443"}
	if ca != nil {
		s.CA = string(ca.PEM)
	}
	b, _ := yaml.Marshal(s)
	writeFile(t, filepath.Join(Dir(f.root, name), SharedFile), string(b))
	return Dir(f.root, name)
}

func (f *proxyFixture) entry(name, dir, fp string) string {
	return fmt.Sprintf("  %s: {dir: '%s', ca: '%s', proxy: {socket: '%s', cluster: %s-in-app}}\n", name, dir, fp, f.sock, name)
}

func (f *proxyFixture) dropIn(t *testing.T, file, entries string) {
	t.Helper()
	writeFile(t, filepath.Join(f.root, ProxyDir, file), "clusters:\n"+entries)
}

func TestProxyFromClustersD(t *testing.T) {
	f := newProxyFixture(t)
	home := f.folder(t, "home", "home", f.ca)
	f.folder(t, "plain", "plain", f.ca)
	f.dropIn(t, "a.yaml", f.entry("home", home, f.fp))

	c, err := Load(f.root, "home")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Proxied() || c.Proxy().Socket != f.sock || c.Proxy().Cluster != "home-in-app" || c.ProxyFile() != filepath.Join(f.root, ProxyDir, "a.yaml") {
		t.Fatalf("home: %+v %s %v", c.Proxy(), c.ProxyFile(), c.proxyErr)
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
	if c, err := Load(f.root, "plain"); err != nil || c.Proxied() {
		t.Fatalf("a folder no entry names: %v %v", c.Proxied(), err)
	}
	// The same folder through a link is the same folder.
	link := filepath.Join(f.root, "link")
	if err := os.Symlink(home, link); err == nil {
		if c, err := LoadDir(link); err != nil || !c.Proxied() || c.proxyErr != nil {
			t.Fatalf("through a link: %v %v", err, c.proxyErr)
		}
	}
}

// The team's cluster.yaml alone never picks whose admin sign-in is used: another folder that says
// it is that cluster, with its CA, gets nothing from the entry.
func TestClusterYAMLCantTakeAnotherFoldersProxy(t *testing.T) {
	f := newProxyFixture(t)
	prod := f.folder(t, "prod", "prod", f.ca)
	f.dropIn(t, "a.yaml", f.entry("prod", prod, f.fp))
	f.folder(t, "staging", "prod", f.ca) // edited to look like prod
	c, err := Load(f.root, "staging")
	if err != nil {
		t.Fatal(err)
	}
	if c.Proxied() {
		t.Fatalf("staging took prod's proxy: %+v %v", c.Proxy(), c.proxyErr)
	}
	// And the folder the entry is for, edited to be another cluster, is refused, never used.
	for name, edit := range map[string]func(){
		"another name": func() { f.folder(t, "prod", "staging", f.ca) },
		"another CA":   func() { f.folder(t, "prod", "prod", f.other) },
		"no CA":        func() { f.folder(t, "prod", "prod", nil) },
	} {
		edit()
		c, err := LoadDir(prod)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Client(); !c.Proxied() || err == nil || c.ErrSSHProxied() == nil {
			t.Errorf("%s: proxied %v, client %v", name, c.Proxied(), err)
		}
	}
}

// What can't be used counts as a proxy and says why: nothing falls back to a credential or to SSH.
func TestProxyEntriesThatCantBeUsed(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"no dir":       {map[string]string{"a.yaml": "  home: {ca: FP, proxy: {socket: SOCK, cluster: home}}\n"}, "names no dir"},
		"relative dir": {map[string]string{"a.yaml": "  home: {dir: clusters/home, ca: FP, proxy: {socket: SOCK, cluster: home}}\n"}, "not a full path"},
		"no ca":        {map[string]string{"a.yaml": "  home: {dir: 'DIR', proxy: {socket: SOCK, cluster: home}}\n"}, "names no ca"},
		"bad socket":   {map[string]string{"a.yaml": "  home: {dir: 'DIR', ca: FP, proxy: {socket: rel.sock, cluster: home}}\n"}, "not a full path"},
		"twice":        {map[string]string{"a.yaml": "  home: {dir: 'DIR', ca: FP, proxy: {socket: SOCK, cluster: home}}\n", "b.yaml": "  home: {dir: 'DIR', ca: FP, proxy: {socket: SOCK, cluster: home}}\n"}, "both"},
		"broken file":  {map[string]string{"a.yaml": "  [", "z.yaml": ""}, "can't be used"},
		"unknown key":  {map[string]string{"a.yaml": "  home: {dir: 'DIR', ca: FP, certificate: /x, proxy: {socket: SOCK, cluster: home}}\n"}, "can't be used"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newProxyFixture(t)
			home := f.folder(t, "home", "home", f.ca)
			for file, text := range tc.files {
				text = strings.NewReplacer("FP", f.fp, "SOCK", f.sock, "DIR", home).Replace(text)
				f.dropIn(t, file, text)
			}
			c, err := Load(f.root, "home")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Client(); !c.Proxied() || err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(c.ErrSSHProxied().Error(), tc.want) {
				t.Errorf("proxied %v, %v", c.Proxied(), err)
			}
		})
	}
	if runtime.GOOS == "windows" { // there the access list is the folder's
		return
	}
	f := newProxyFixture(t)
	home := f.folder(t, "home", "home", f.ca)
	f.dropIn(t, "a.yaml", f.entry("home", home, f.fp))
	if err := os.Chmod(filepath.Join(f.root, ProxyDir, "a.yaml"), 0o666); err != nil {
		t.Fatal(err)
	}
	c, _ := Load(f.root, "home")
	if _, err := c.Client(); !c.Proxied() || err == nil || !strings.Contains(err.Error(), "other accounts can write it") {
		t.Fatalf("a file others can write: %v %v", c.Proxied(), err)
	}
}

func TestHeldByProxy(t *testing.T) {
	f := newProxyFixture(t)
	f.dropIn(t, "a.yaml", f.entry("home", "/elsewhere/home", f.fp))
	if held, err := HeldByProxy(filepath.Join(f.root, "new"), f.ca.PEM); err != nil || !strings.HasSuffix(held, "a.yaml") {
		t.Fatalf("held: %q %v", held, err)
	}
	if held, err := HeldByProxy(filepath.Join(f.root, "new"), f.other.PEM); err != nil || held != "" {
		t.Fatalf("another cluster: %q %v", held, err)
	}
	// An entry for that very folder counts whatever its CA.
	if held, err := HeldByProxy("/elsewhere/home", f.other.PEM); err != nil || held == "" {
		t.Fatalf("the folder itself: %q %v", held, err)
	}
}

// Without a home folder there is no clusters.d, and a folder named with --cluster-dir still loads.
func TestNoHomeNoProxy(t *testing.T) {
	f := newProxyFixture(t)
	home := f.folder(t, "home", "home", f.ca)
	t.Setenv(EnvHome, "")
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	if c, err := LoadDir(home); err != nil || c.Proxied() {
		t.Fatalf("%v %v", err, c != nil && c.Proxied())
	}
}

// The folder is the folder however its path is spelled; files that are an editor's or the OS's are
// left alone; what is ambiguous stops every folder, and says which file to fix.
func TestProxyFolderAndFiles(t *testing.T) {
	f := newProxyFixture(t)
	home := f.folder(t, "home", "home", f.ca)
	upper := filepath.Join(f.root, "clusters", "HOME")
	caseBlind := false
	if fi, err := os.Stat(upper); err == nil {
		hi, _ := os.Stat(home)
		caseBlind = os.SameFile(fi, hi)
	}
	f.dropIn(t, "a.yml", f.entry("home", upper, f.fp)) // .yml, and the path in another case
	for _, junk := range []string{".#a.yaml", "._a.yaml"} {
		writeFile(t, filepath.Join(f.root, ProxyDir, junk), "not yaml [")
	}
	c, err := Load(f.root, "home")
	if err != nil {
		t.Fatal(err)
	}
	if caseBlind && (!c.Proxied() || c.proxyErr != nil) {
		t.Fatalf("the folder under another spelling: proxied %v, %v", c.Proxied(), c.proxyErr)
	}
	if !caseBlind && c.Proxied() {
		t.Fatalf("a case-sensitive disk: another folder's entry was taken: %v", c.proxyErr)
	}

	writeFile(t, filepath.Join(f.root, ProxyDir, "b.YAML"), "clusters: {}\n---\nclusters: {}\n")
	c, _ = Load(f.root, "home")
	if _, err := c.Client(); !c.Proxied() || err == nil || !strings.Contains(err.Error(), "b.YAML") ||
		!strings.Contains(err.Error(), "more than one YAML document") || !strings.Contains(err.Error(), "every cluster folder") {
		t.Fatalf("a second document: %v", err)
	}
	if err := os.Remove(filepath.Join(f.root, ProxyDir, "b.YAML")); err != nil {
		t.Fatal(err)
	}
	// clusters.d as a link to a folder that is gone is not "no clusters.d".
	if err := os.RemoveAll(filepath.Join(f.root, ProxyDir)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(f.root, "gone"), filepath.Join(f.root, ProxyDir)); err == nil {
		c, _ = Load(f.root, "home")
		if _, err := c.Client(); !c.Proxied() || err == nil {
			t.Fatalf("a dangling clusters.d: %v %v", c.Proxied(), err)
		}
	}
}

// A folder that is there but can't be loaded counts as proxied, with why.
func TestUnusable(t *testing.T) {
	c := Unusable("/x", fmt.Errorf("broken"))
	if !c.Proxied() || !strings.Contains(c.ErrSSHProxied().Error(), "can't be read (broken)") {
		t.Fatalf("%v %v", c.Proxied(), c.ErrSSHProxied())
	}
}

// A program's file may start with a dot; only an editor's lock file and macOS's ._ files are left
// alone. A dir that can't be looked at stops every folder: it might be this one.
func TestProxyFilesDotsAndUnreadableDirs(t *testing.T) {
	f := newProxyFixture(t)
	home := f.folder(t, "home", "home", f.ca)
	f.dropIn(t, ".vault.yaml", f.entry("home", home, f.fp))
	c, err := Load(f.root, "home")
	if err != nil || !c.Proxied() || c.proxyErr != nil {
		t.Fatalf(".vault.yaml: %v %v", err, c.proxyErr)
	}
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		return
	}
	shut := filepath.Join(f.root, "shut")
	if err := os.MkdirAll(filepath.Join(shut, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.dropIn(t, "b.yaml", f.entry("other", filepath.Join(shut, "inside"), f.fp))
	if err := os.Chmod(shut, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shut, 0o700) })
	c, _ = Load(f.root, "home")
	if _, err := c.Client(); err == nil || !strings.Contains(err.Error(), "can't be looked at") {
		t.Fatalf("a dir that can't be looked at: %v", err)
	}
}

// A folder that isn't made yet is the same folder through a link to its parent.
func TestSameFolderNotMadeYet(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	if err := os.Mkdir(filepath.Join(root, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "link")); err != nil {
		t.Skip(err)
	}
	if !sameFolder(filepath.Join(root, "link", "home"), filepath.Join(root, "real", "home")) {
		t.Fatal("a folder to be made, through a link to its parent")
	}
	if sameFolder(filepath.Join(root, "link", "home"), filepath.Join(root, "real", "other")) {
		t.Fatal("two names taken for one folder")
	}
}

// Through a link whose own folders aren't made yet (a new machine's ~/.kevaso/clusters).
func TestSameFolderThroughALinkNothingMadeYet(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	if err := os.Mkdir(filepath.Join(root, ".kevaso"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, ".kevaso"), filepath.Join(root, "k")); err != nil {
		t.Skip(err)
	}
	if !sameFolder(filepath.Join(root, "k", "clusters", "home"), filepath.Join(root, ".kevaso", "clusters", "home")) {
		t.Fatal("a folder to be made two levels under a link")
	}
	if sameFolder(filepath.Join(root, "k", "clusters", "home"), filepath.Join(root, ".kevaso", "other", "home")) {
		t.Fatal("two folders taken for one")
	}
}
