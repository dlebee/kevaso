package admconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFolder(t *testing.T, dir, cluster string) {
	t.Helper()
	if err := NewDir(dir, cluster).Save(); err != nil {
		t.Fatal(err)
	}
}

// The folder a command acts on: --cluster-dir, then $KVOADM_CLUSTER_DIR, then a cluster.yaml in
// the current directory or a parent, then ~/.kevaso/clusters/NAME.
func TestLocateOrder(t *testing.T) {
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(tmp, "home")
	t.Setenv(EnvHome, root)
	t.Setenv(EnvCluster, "")
	t.Setenv(EnvDir, "")
	flagDir, envDir, repo := filepath.Join(tmp, "flag"), filepath.Join(tmp, "env"), filepath.Join(tmp, "repo")
	writeFolder(t, flagDir, "byflag")
	writeFolder(t, envDir, "byenv")
	writeFolder(t, repo, "byrepo")
	writeFolder(t, Dir(root, "byname"), "byname")
	deep := filepath.Join(repo, "infra", "deep")
	elsewhere := filepath.Join(tmp, "elsewhere")
	for _, d := range []string{deep, elsewhere} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 4. Nothing else says: the only cluster under the home.
	if got, err := Locate(Where{Cwd: elsewhere}); err != nil || got != Dir(root, "byname") {
		t.Fatalf("by name: %q %v", got, err)
	}
	// 3. A cluster.yaml in a parent wins over the home, from any depth.
	if got, err := Locate(Where{Cwd: deep}); err != nil || got != repo {
		t.Fatalf("from a parent: %q %v", got, err)
	}
	// 2. The environment wins over the current directory.
	t.Setenv(EnvDir, envDir)
	if got, err := Locate(Where{Cwd: deep}); err != nil || got != envDir {
		t.Fatalf("from the environment: %q %v", got, err)
	}
	// 1. The flag wins over everything.
	if got, err := Locate(Where{Dir: flagDir, Cwd: deep}); err != nil || got != flagDir {
		t.Fatalf("from the flag: %q %v", got, err)
	}
	t.Setenv(EnvDir, "")

	// --cluster agreeing with the folder found is fine; naming another cluster is refused, never
	// silently acted on.
	if got, err := Locate(Where{Cluster: "byrepo", Cwd: deep}); err != nil || got != repo {
		t.Fatalf("--cluster that agrees: %q %v", got, err)
	}
	_, err = Locate(Where{Cluster: "byname", Cwd: deep})
	if err == nil || !strings.Contains(err.Error(), `is cluster "byrepo"'s folder, but --cluster byname was given`) || !strings.Contains(err.Error(), "--cluster-dir") {
		t.Fatalf("--cluster naming another cluster than the folder found: %v", err)
	}
	if _, err := Locate(Where{Dir: flagDir, Cluster: "other"}); err == nil {
		t.Fatal("--cluster-dir and a --cluster that disagrees accepted")
	}
	// $KVOADM_CLUSTER is ambient: the folder found wins over it.
	t.Setenv(EnvCluster, "byname")
	if got, err := Locate(Where{Cwd: deep}); err != nil || got != repo {
		t.Fatalf("the folder found against $KVOADM_CLUSTER: %q %v", got, err)
	}
	if got, err := Locate(Where{Cwd: elsewhere}); err != nil || got != Dir(root, "byname") {
		t.Fatalf("$KVOADM_CLUSTER: %q %v", got, err)
	}
}

// Another tool's cluster.yaml (kind, eksctl) in a parent is not kvoadm's folder.
func TestLocateIgnoresAnotherToolsClusterYAML(t *testing.T) {
	tmp := t.TempDir()
	root := filepath.Join(tmp, "home")
	t.Setenv(EnvHome, root)
	t.Setenv(EnvCluster, "")
	t.Setenv(EnvDir, "")
	writeFolder(t, Dir(root, "mine"), "mine")
	other := filepath.Join(tmp, "k8s")
	_ = os.MkdirAll(other, 0o755)
	for _, text := range []string{"kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\n", "server: https://x\n", "cluster: {name: x}\n", ": not yaml"} {
		if err := os.WriteFile(filepath.Join(other, SharedFile), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := Locate(Where{Cwd: other}); err != nil || got != Dir(root, "mine") {
			t.Fatalf("%q taken for kvoadm's: %q %v", text, got, err)
		}
	}
}

// kvoadm init makes ~/.kevaso/clusters/NAME, or the folder named, and adopts a teammate's clone.
func TestForInit(t *testing.T) {
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(tmp, "home")
	t.Setenv(EnvHome, root)
	t.Setenv(EnvCluster, "")
	t.Setenv(EnvDir, "")
	empty := filepath.Join(tmp, "empty")
	_ = os.MkdirAll(empty, 0o755)
	if dir, exists, err := ForInit(Where{Cwd: empty}); err != nil || exists || dir != Dir(root, DefaultCluster) {
		t.Fatalf("no name: %q %v %v", dir, exists, err)
	}
	if dir, exists, err := ForInit(Where{Cluster: "prod", Cwd: empty}); err != nil || exists || dir != Dir(root, "prod") {
		t.Fatalf("--cluster: %q %v %v", dir, exists, err)
	}
	if dir, exists, err := ForInit(Where{Dir: filepath.Join(tmp, "repo", "kevaso"), Cluster: "prod", Cwd: empty}); err != nil || exists || dir != filepath.Join(tmp, "repo", "kevaso") {
		t.Fatalf("--cluster-dir: %q %v %v", dir, exists, err)
	}
	clone := filepath.Join(tmp, "clone")
	writeFolder(t, clone, "team")
	_ = os.Remove(filepath.Join(clone, LocalFile))
	if dir, exists, err := ForInit(Where{Cwd: clone}); err != nil || !exists || dir != clone {
		t.Fatalf("a teammate's clone: %q %v %v", dir, exists, err)
	}
	if _, _, err := ForInit(Where{Cluster: "other", Cwd: clone}); err == nil {
		t.Fatal("init --cluster other inside cluster team's folder accepted")
	}
}

// The folder's .gitignore names every private file, keeps what was there, and is written once.
func TestEnsureGitignore(t *testing.T) {
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(repo, "kevaso")
	writeFolder(t, dir, "c")
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("node_modules"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		in, err := c.EnsureGitignore()
		if err != nil || !in {
			t.Fatalf("inside a repository: %v %v", in, err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, ".gitignore"))
	got := string(b)
	if !strings.HasPrefix(got, "node_modules\n") || strings.Count(got, gitignoreMark) != 1 {
		t.Fatalf(".gitignore:\n%s", got)
	}
	for _, f := range []string{"local.yaml", "admin.key", "admin.crt", "signing.key", "ssh/", "kvo-admin.yaml"} {
		if !strings.Contains(got, "\n"+f+"\n") {
			t.Fatalf(".gitignore lacks %s:\n%s", f, got)
		}
	}
	if strings.Contains(got, "\n*\n") || strings.Contains(got, "\ncluster.yaml\n") {
		t.Fatalf("the folder may be a repository's own: only kvoadm's files are named:\n%s", got)
	}
	lone := NewDir(filepath.Join(t.TempDir(), "x"), "c")
	if err := lone.Save(); err != nil {
		t.Fatal(err)
	}
	if in, err := lone.EnsureGitignore(); err != nil || in {
		t.Fatalf("outside a repository: %v %v", in, err)
	}
}

// The inventory: a host's role, addresses and host key are in cluster.yaml, and a role kvoadm
// doesn't know is refused on read.
func TestInventory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "c")
	c := NewDir(dir, "c")
	c.RecordHost("sys", "root@203.0.113.9:22", "SHA256:aaa")
	c.SetRole("sys", RoleFull, true)
	c.RecordHost("db", "root@203.0.113.10:22", "SHA256:bbb")
	c.SetRole("db", RoleDBOnly, true) // only a full control plane runs silos
	c.SetRole("w1", RoleWorker, false)
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	got, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if h := got.Shared.Hosts["sys"]; h.Role != RoleFull || !h.Silos || h.HostKey != "SHA256:aaa" || len(h.Addresses) != 1 {
		t.Fatalf("sys: %+v", h)
	}
	if h := got.Shared.Hosts["db"]; h.Role != RoleDBOnly || h.Silos {
		t.Fatalf("db: %+v", h)
	}
	if got.HostKey("db") != "SHA256:bbb" || strings.Join(got.HostNames(), ",") != "db,sys,w1" {
		t.Fatalf("%q %v", got.HostKey("db"), got.HostNames())
	}
	local, _ := os.ReadFile(got.LocalPath())
	if strings.Contains(string(local), "SHA256") {
		t.Fatalf("host keys are the team's, not this machine's:\n%s", local)
	}
	_ = os.WriteFile(got.SharedPath(), []byte("cluster: c\nhosts:\n  x: {role: state-only}\n"), 0o644)
	if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "want full, db-only or worker") {
		t.Fatalf("an unknown role: %v", err)
	}
	// A folder kvoadm made is private; one that was there keeps its mode.
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("a folder kvoadm made: %v", st.Mode().Perm())
	}
	shared := filepath.Join(t.TempDir(), "repo")
	_ = os.Mkdir(shared, 0o755)
	if err := NewDir(shared, "c").Save(); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(shared); st.Mode().Perm() != 0o755 {
		t.Fatalf("a repository's folder was made private: %v", st.Mode().Perm())
	}
}
