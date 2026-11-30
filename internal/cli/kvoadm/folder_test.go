package kvoadm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/admconfig"
)

// writeSSHKey writes an ed25519 key pair the way ssh-keygen does: NAME and NAME.pub.
func writeSSHKey(t *testing.T, dir, name string) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(blk), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".pub", ssh.MarshalAuthorizedKey(sp), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// folderEnv is a home of its own: no cluster folder, no cluster.yaml above the current directory.
func folderEnv(t *testing.T) (home string) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv(admconfig.EnvHome, filepath.Join(home, ".kevaso"))
	t.Setenv(admconfig.EnvCluster, "")
	t.Setenv(admconfig.EnvDir, "")
	t.Chdir(home)
	return home
}

func runKvoadm(args ...string) (stdout, stderr string, code int) {
	var o, e bytes.Buffer
	code = Run(context.Background(), args, strings.NewReader(""), &o, &e)
	return o.String(), e.String(), code
}

func TestParseFolderInit(t *testing.T) {
	o, err := parseFolderInit([]string{"--ssh-key", "/k", "--cluster", "prod", "--cluster-dir", "/repo/kevaso"})
	if err != nil || o.SSHKey != "/k" || o.Cluster != "prod" || o.Dir != "/repo/kevaso" {
		t.Fatalf("%+v %v", o, err)
	}
	if o, err := parseFolderInit(nil); err != nil || o != (FolderOptions{}) {
		t.Fatalf("no flags: %+v %v", o, err)
	}
	// The old spelling, a machine: refused, with the command that installs it.
	_, err = parseFolderInit([]string{"root@203.0.113.9", "--ssh-key", "/k"})
	if err == nil || !strings.Contains(err.Error(), "kvoadm init takes no machine") || !strings.Contains(err.Error(), "kvoadm system install --host root@203.0.113.9") {
		t.Fatalf("a machine given to init: %v", err)
	}
	if _, err := parseFolderInit([]string{"--kevasod", "/k"}); err == nil || !strings.Contains(err.Error(), "kvoadm system install") {
		t.Fatalf("a machine's flag given to init: %v", err)
	}
	for _, bad := range [][]string{{"--ssh-key"}, {"--cluster", "a/b"}, {"--cluster", "../x"}} {
		if _, err := parseFolderInit(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

// kvoadm init makes the folder with the key in local.yaml and touches nothing else; a second run
// keeps what's there.
func TestInitMakesTheFolderWithTheKey(t *testing.T) {
	home := folderEnv(t)
	key := writeSSHKey(t, filepath.Join(home, ".ssh"), "id_ed25519")
	out, errs, code := runKvoadm("init", "--ssh-key", key, "--cluster", "prod")
	if code != 0 {
		t.Fatalf("init: exit %d %s", code, errs)
	}
	dir := filepath.Join(home, ".kevaso", "clusters", "prod")
	kc, err := admconfig.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if kc.Cluster() != "prod" || kc.SSHKey() != key || kc.Server() != "" {
		t.Fatalf("the folder: cluster %q key %q server %q", kc.Cluster(), kc.SSHKey(), kc.Server())
	}
	shared, _ := os.ReadFile(kc.SharedPath())
	if strings.Contains(string(shared), "id_ed25519") {
		t.Fatalf("the key's path is in cluster.yaml:\n%s", shared)
	}
	for _, want := range []string{"cluster folder " + dir + " made for cluster prod", "SSH key " + key + " recorded in", "kvoadm system install --host"} {
		if !strings.Contains(out, want) {
			t.Fatalf("init said:\n%s\nwant %q", out, want)
		}
	}
	if gi, _ := os.ReadFile(filepath.Join(dir, ".gitignore")); !strings.Contains(string(gi), "local.yaml") {
		t.Fatalf(".gitignore:\n%s", gi)
	}
	if !strings.Contains(out, "if you keep this folder in git") {
		t.Fatalf("outside a repository init says what to ignore:\n%s", out)
	}
	// Again, with no flag and no terminal: the key it has is kept, nothing is asked.
	out, errs, code = runKvoadm("init", "--cluster", "prod")
	if code != 0 || !strings.Contains(out, "was already there") || !strings.Contains(out, "SSH key "+key+" kept") {
		t.Fatalf("a second init: exit %d\n%s%s", code, out, errs)
	}
	// Until a machine is installed, a command that needs the cluster says which one installs it.
	_, errs, code = runKvoadm("host", "list")
	if code == 0 || !strings.Contains(errs, "cluster prod has no machine yet") || !strings.Contains(errs, "kvoadm system install --host ADDRESS") {
		t.Fatalf("host list before any machine: exit %d %s", code, errs)
	}
}

// With no terminal and no --ssh-key, init refuses and names the flag: it never guesses a key.
func TestInitWithoutATerminalNeedsTheFlag(t *testing.T) {
	home := folderEnv(t)
	writeSSHKey(t, filepath.Join(home, ".ssh"), "id_ed25519")
	_, errs, code := runKvoadm("init")
	if code == 0 || !strings.Contains(errs, "can't ask without a terminal: pass --ssh-key PATH") {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if _, err := os.Stat(filepath.Join(home, ".kevaso", "clusters")); !os.IsNotExist(err) {
		t.Fatal("a refused init left a folder behind")
	}
}

// init in a repository: --cluster-dir puts the folder there, its .gitignore keeps local.yaml out,
// and from inside the repository later commands find it with no flag.
func TestInitInARepository(t *testing.T) {
	home := folderEnv(t)
	key := writeSSHKey(t, filepath.Join(home, ".ssh"), "id_ed25519")
	repo := filepath.Join(home, "infra")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, errs, code := runKvoadm("init", "--ssh-key", key, "--cluster", "prod", "--cluster-dir", repo)
	if code != 0 || !strings.Contains(out, "keeps local.yaml and the other private files out of git") {
		t.Fatalf("init --cluster-dir: exit %d\n%s%s", code, out, errs)
	}
	if st, _ := os.Stat(repo); runtime.GOOS != "windows" && st.Mode().Perm() != 0o755 {
		t.Fatalf("the repository's own folder changed mode: %v", st.Mode().Perm())
	}
	sub := filepath.Join(repo, "docs")
	_ = os.Mkdir(sub, 0o755)
	t.Chdir(sub)
	// From a sub-directory, with no flag: the repository's folder is the one found.
	_, errs, _ = runKvoadm("host", "list")
	if !strings.Contains(errs, "cluster prod has no machine yet") || !strings.Contains(errs, filepath.Join(repo, "cluster.yaml")) {
		t.Fatalf("the folder found from a sub-directory: %s", errs)
	}
	// A teammate's clone: cluster.yaml alone. init adopts it and writes this machine's local.yaml.
	if err := os.Remove(filepath.Join(repo, "local.yaml")); err != nil {
		t.Fatal(err)
	}
	out, errs, code = runKvoadm("init", "--ssh-key", key)
	kc, err := admconfig.LoadDir(repo)
	if code != 0 || err != nil || kc.SSHKey() != key || !strings.Contains(out, "was already there: its cluster.yaml is kept") {
		t.Fatalf("init in a clone: exit %d %v\n%s%s", code, err, out, errs)
	}
}

func TestSSHKeysInAndCheck(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".ssh")
	a := writeSSHKey(t, dir, "id_ed25519")
	b := writeSSHKey(t, dir, "work")
	_ = os.WriteFile(filepath.Join(dir, "orphan.pub"), []byte("ssh-ed25519 AAAA x"), 0o644) // no private half
	_ = os.WriteFile(filepath.Join(dir, "known_hosts"), []byte("x"), 0o644)
	if got := sshKeysIn(dir); len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("keys found: %v", got)
	}
	if got := sshKeysIn(filepath.Join(dir, "none")); got != nil {
		t.Fatalf("no ~/.ssh: %v", got)
	}
	if got, err := checkSSHKey(a); err != nil || got != a {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := checkSSHKey(a + ".pub"); err == nil || !strings.Contains(err.Error(), "is a public key: give the private one") {
		t.Fatalf("the public half: %v", err)
	}
	if _, err := checkSSHKey(filepath.Join(dir, "known_hosts")); err == nil || !strings.Contains(err.Error(), "is not an SSH private key") {
		t.Fatalf("not a key: %v", err)
	}
	if _, err := checkSSHKey(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing file accepted")
	}
	// The flag wins; the folder's key is kept; and without a terminal nothing is asked.
	in, out := strings.NewReader(""), &bytes.Buffer{}
	if got, kept, err := chooseSSHKey(b, a, []string{a, b}, in, out); err != nil || kept || got != b {
		t.Fatalf("the flag: %q %v %v", got, kept, err)
	}
	if got, kept, err := chooseSSHKey("", a, nil, in, out); err != nil || !kept || got != a {
		t.Fatalf("the folder's: %q %v %v", got, kept, err)
	}
	if _, _, err := chooseSSHKey("", "", []string{a}, in, out); err != errInitNoTerminal {
		t.Fatalf("no terminal, one key in ~/.ssh: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("something was asked without a terminal: %q", out.String())
	}
}

func TestTakeClusterDir(t *testing.T) {
	rest, dir, err := takeClusterDir([]string{"host", "list", "--cluster-dir", "/r"})
	if err != nil || dir != "/r" || strings.Join(rest, " ") != "host list" {
		t.Fatalf("%v %q %v", rest, dir, err)
	}
	rest, dir, _ = takeClusterDir([]string{"--cluster-dir", "/r", "reset", "w1"})
	if dir != "/r" || strings.Join(rest, " ") != "reset w1" {
		t.Fatalf("%v %q", rest, dir)
	}
	// kvoadm kvo: only before the kvo command; kvo's own arguments pass untouched.
	rest, dir, _ = takeClusterDir([]string{"kvo", "--cluster-dir", "/r", "get", "hosts", "--cluster-dir", "x"})
	if dir != "/r" || strings.Join(rest, " ") != "kvo get hosts --cluster-dir x" {
		t.Fatalf("%v %q", rest, dir)
	}
	rest, dir, _ = takeClusterDir([]string{"kvo", "--cluster", "c", "--cluster-dir", "/r", "get", "hosts"})
	if dir != "/r" || strings.Join(rest, " ") != "kvo --cluster c get hosts" {
		t.Fatalf("%v %q", rest, dir)
	}
	if _, _, err := takeClusterDir([]string{"host", "list", "--cluster-dir"}); err == nil {
		t.Fatal("--cluster-dir with no value accepted")
	}
}

func TestParseSystemInstall(t *testing.T) {
	o, err := parseSystemInstall([]string{"--host", "ubuntu@203.0.113.10", "--kevasod", "/k", "--name", "cp-1", "--ssh-port", "2222"})
	if err != nil || o.User != "ubuntu" || o.Address != "203.0.113.10" || o.Name != "cp-1" || o.SSHPort != 2222 || o.SSHKey != "" {
		t.Fatalf("%+v %v", o, err)
	}
	_, err = parseSystemInstall([]string{"--kevasod", "/k"})
	if err == nil || !strings.Contains(err.Error(), "which machine? give --host [USER@]ADDRESS") {
		t.Fatalf("no --host: %v", err)
	}
	_, err = parseSystemInstall([]string{"--host", "a", "--host", "b", "--kevasod", "/k"})
	if err == nil || !strings.Contains(err.Error(), "one --host for now (got a, b)") {
		t.Fatalf("two hosts: %v", err)
	}
	for _, bad := range [][]string{{"--host"}, {"--host", "--kevasod", "/k"}, {"--host", "a", "b", "--kevasod", "/k"}} {
		if _, err := parseSystemInstall(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

// system install starts from the folder: without one it says to run kvoadm init, and with one
// that records no key it says how to give one. Neither reaches a machine.
func TestSystemInstallNeedsTheFolderAndAKey(t *testing.T) {
	home := folderEnv(t)
	_, errs, code := runKvoadm("system", "install", "--host", "root@203.0.113.9", "--kevasod", "/k")
	if code == 0 || !strings.Contains(errs, "run kvoadm init first") {
		t.Fatalf("no folder: exit %d %s", code, errs)
	}
	if err := admconfig.NewDir(admconfig.Dir(filepath.Join(home, ".kevaso"), "c"), "c").Save(); err != nil {
		t.Fatal(err)
	}
	_, errs, code = runKvoadm("system", "install", "--host", "root@203.0.113.9", "--kevasod", "/k")
	if code == 0 || !strings.Contains(errs, "no SSH key to log in with: run kvoadm init") || !strings.Contains(errs, "or pass --ssh-key PATH") {
		t.Fatalf("no key: exit %d %s", code, errs)
	}
	// Every command that logs in says the same when no key is known.
	for _, cmd := range [][]string{
		{"reset", "root@203.0.113.9", "--yes"},
		{"backup", "root@203.0.113.9", "--output", filepath.Join(home, "b")},
		{"kms", "rotate", "root@203.0.113.9"},
		{"host", "kept", "root@203.0.113.9"},
		{"host", "trust-control-plane", "root@203.0.113.9"},
		{"host", "enable-worker", "root@203.0.113.9"},
	} {
		_, errs, code := runKvoadm(cmd...)
		if code == 0 || !strings.Contains(errs, "no SSH key to log in with: run kvoadm init") {
			t.Errorf("kvoadm %s with no key: exit %d %s", strings.Join(cmd, " "), code, errs)
		}
	}
}

func host(name string, cp, stateOnly, worker bool, ssh, key string) v1.Host {
	h := v1.Host{ObjectMeta: meta.ObjectMeta{Name: name}}
	if cp {
		h.Spec.Components.ControlPlane = &v1.ControlPlaneSpec{StateOnly: stateOnly}
	}
	if worker {
		h.Spec.Components.Worker = &v1.WorkerSpec{}
	}
	if ssh != "" {
		h.Annotations = map[string]string{AnnotationSSH: ssh, AnnotationSSHHostKey: key}
	}
	return h
}

func TestHostRole(t *testing.T) {
	for _, c := range []struct {
		h     v1.Host
		role  string
		silos bool
	}{
		{host("a", true, false, false, "", ""), "full", false},
		{host("b", true, false, true, "", ""), "full", true},
		{host("c", true, true, false, "", ""), "db-only", false},
		{host("d", false, false, true, "", ""), "worker", false},
	} {
		if role, silos := hostRole(&c.h); role != c.role || silos != c.silos {
			t.Errorf("%s: %s %v, want %s %v", c.h.Name, role, silos, c.role, c.silos)
		}
	}
}

// host sync makes the folder's hosts the cluster's: new ones added, gone ones dropped, roles and
// host keys brought up to date, the team's own addresses kept first.
func TestSyncInventory(t *testing.T) {
	cfg := admconfig.NewDir(filepath.Join(t.TempDir(), "c"), "c")
	cfg.RecordHost("sys", "root@sys.tailnet.example", "SHA256:old")
	cfg.SetRole("sys", admconfig.RoleFull, false)
	cfg.RecordHost("gone", "root@10.0.0.9:22", "SHA256:g")
	cfg.SetRole("gone", admconfig.RoleWorker, false)
	hosts := []v1.Host{
		host("w1", false, false, true, "ubuntu@10.0.0.5:22", "SHA256:w1"),
		host("sys", true, false, true, "root@203.0.113.9:22", "SHA256:new"),
		host("db", true, true, false, "", ""),
	}
	if got := Unlisted(cfg, hosts); strings.Join(got, ",") != "db,w1" {
		t.Fatalf("unlisted: %v", got)
	}
	lines := strings.Join(SyncInventory(cfg, hosts), "\n")
	for _, want := range []string{
		"db: added (db-only; no SSH address recorded: kvoadm host ssh db add [USER@]ADDRESS)",
		"sys: role full, runs silos, was full",
		"sys: address root@203.0.113.9:22 added",
		"sys: host key SHA256:new",
		"w1: added (worker; ubuntu@10.0.0.5:22)",
		"gone: removed (the cluster has no such host)",
	} {
		if !strings.Contains(lines, want) {
			t.Fatalf("sync said:\n%s\nwant %q", lines, want)
		}
	}
	sys := cfg.Shared.Hosts["sys"]
	if !sys.Silos || sys.HostKey != "SHA256:new" || strings.Join(sys.Addresses, " ") != "root@sys.tailnet.example root@203.0.113.9:22" {
		t.Fatalf("sys: %+v", sys)
	}
	if cfg.HasHost("gone") || cfg.Shared.Hosts["db"].Role != admconfig.RoleDBOnly || cfg.Shared.Hosts["w1"].Role != admconfig.RoleWorker {
		t.Fatalf("hosts: %+v", cfg.Shared.Hosts)
	}
	if again := SyncInventory(cfg, hosts); len(again) != 0 {
		t.Fatalf("a second sync changed something: %v", again)
	}
	if len(Unlisted(cfg, hosts)) != 0 {
		t.Fatal("still unlisted after a sync")
	}
}
