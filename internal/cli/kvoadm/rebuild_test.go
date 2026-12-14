package kvoadm

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/admconfig"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/sshboot"
)

func TestUnitArgsFromSystemdAndLaunchd(t *testing.T) {
	unit := Unit(InitOptions{Name: "cp1", InternalIP: "10.0.0.1", Cluster: "home", Address: "10.0.0.1", Worker: true})
	args := unitArgs(unit)
	if len(args) < 3 || args[0] != "control-plane" || args[2] != "cp1" {
		t.Fatalf("systemd: %q", args)
	}
	plist := MacWorkerPlist([]string{"worker", "--name", "mac&1", "--server", "https://10.0.0.1:6443"})
	if got := unitArgs(plist); strings.Join(got, " ") != "worker --name mac&1 --server https://10.0.0.1:6443" {
		t.Fatalf("launchd: %q", got)
	}
	if len(unitArgs("")) != 0 {
		t.Fatal("no unit: want no args")
	}
}

func TestReadUnitFactsFromEachKindOfUnit(t *testing.T) {
	for _, tc := range []struct {
		args          string
		role, cluster string
		silos         bool
		reach         string
	}{
		{"control-plane --name a --internal-ip 10.0.0.1 --cluster home --worker --runtime none", admconfig.RoleFull, "home", true, "10.0.0.1"},
		{"control-plane --name a --internal-ip 10.0.0.1 --external-ip 203.0.113.1 --cluster home", admconfig.RoleFull, "home", false, "203.0.113.1"},
		{"control-plane --name a --cluster home --state-only --mesh=false", admconfig.RoleDBOnly, "home", false, "198.51.100.7"},
		{"worker --name a --server https://10.0.0.1:6443,https://10.0.0.2:6443 --runtime none", admconfig.RoleWorker, "", false, "198.51.100.7"},
	} {
		m := machineFacts{From: "x", Address: "198.51.100.7"}
		if err := readUnitFacts(&m, strings.Fields(tc.args)); err != nil {
			t.Fatalf("%s: %v", tc.args, err)
		}
		if m.Name != "a" || m.Role != tc.role || m.Cluster != tc.cluster || m.Silos != tc.silos || m.Reach != tc.reach {
			t.Errorf("%s: %+v", tc.args, m)
		}
	}
	m := machineFacts{From: "w"}
	_ = readUnitFacts(&m, strings.Fields("worker --name a --server https://10.0.0.1:6443,https://10.0.0.2:6443"))
	if len(m.Servers) != 2 {
		t.Errorf("a worker's servers: %q", m.Servers)
	}
	for _, bad := range []string{"", "dev --listen 127.0.0.1:8080", "worker --server https://x:6443"} {
		if err := readUnitFacts(&machineFacts{From: "x"}, strings.Fields(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAdminsReadBackFromTheirBlock(t *testing.T) {
	_, a := clientKeyFile(t)
	_, b := clientKeyFile(t)
	ka := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(a)))
	kb := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(b)))
	admins := []admconfig.Admin{{Name: "david", SSHKeys: []string{ka}}, {Name: "erin", SSHKeys: []string{kb}}}
	file := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKfakefakefakefakefakefakefakefakefakefakefake someone\n" + AdminsBlock(admins)
	got := adminsIn(file)
	if len(got) != 2 || got[0].Name != "david" || got[0].SSHKeys[0] != ka || got[1].Name != "erin" {
		t.Fatalf("%+v", got)
	}
	if adminOfKey(got, kb) != "erin" || adminOfKey(got, "ssh-ed25519 nope") != "" {
		t.Fatal("adminOfKey")
	}
}

func TestAgreeOnOneCluster(t *testing.T) {
	cp := machineFacts{Name: "cp1", Cluster: "home", CA: "CA1"}
	w := machineFacts{Name: "w1", CA: "CA1"}
	if c, ca, err := agreeOn([]machineFacts{w, cp}, ""); err != nil || c != "home" || ca != "CA1" {
		t.Fatalf("%s %s %v", c, ca, err)
	}
	if _, _, err := agreeOn([]machineFacts{w}, ""); err == nil || !strings.Contains(err.Error(), "--cluster NAME") {
		t.Fatalf("workers only: %v", err)
	}
	if c, _, err := agreeOn([]machineFacts{w}, "home"); err != nil || c != "home" {
		t.Fatalf("workers and --cluster: %s %v", c, err)
	}
	other := machineFacts{Name: "x", Cluster: "work", CA: "CA1"}
	if _, _, err := agreeOn([]machineFacts{cp, other}, ""); err == nil {
		t.Fatal("two clusters accepted")
	}
	if _, _, err := agreeOn([]machineFacts{cp, {Name: "y", CA: "CA2"}}, ""); err == nil {
		t.Fatal("two CAs accepted")
	}
	if _, _, err := agreeOn([]machineFacts{cp}, "work"); err == nil {
		t.Fatal("--cluster against the machines accepted")
	}
}

func TestParseInitFrom(t *testing.T) {
	o, err := parseFolderInit([]string{"--from", "root@a", "--from", "b:2222", "--name", "david", "--yes", "--ssh-key", "/k"})
	if err != nil || len(o.From) != 2 || o.From[1] != "b:2222" || o.Name != "david" || !o.Yes || o.SSHKey != "/k" {
		t.Fatalf("%+v %v", o, err)
	}
	if _, err := parseFolderInit([]string{"--yes"}); err == nil || !strings.Contains(err.Error(), "--from") {
		t.Fatalf("--yes alone: %v", err)
	}
}

func TestPlanSaysWhatItReplaces(t *testing.T) {
	up := planText(rebuildPlan{Dir: "/f", Cluster: "home", Admin: "david", SSHKey: "/k", Up: true, Signer: "cp1"})
	for _, want := range []string{"every host the cluster lists", "Every older certificate of david stops working", "signing key", sshboot.SigningKeyPath} {
		if !strings.Contains(up, want) {
			t.Errorf("up plan lacks %q:\n%s", want, up)
		}
	}
	down := planText(rebuildPlan{Dir: "/f", Cluster: "home", Admin: "david", SSHKey: "/k", Machines: []machineFacts{{Name: "cp1"}, {Name: "w1"}}})
	for _, want := range []string{"2 machine(s) named (cp1, w1)", "The control plane is down", "the machines named"} {
		if !strings.Contains(down, want) {
			t.Errorf("down plan lacks %q:\n%s", want, down)
		}
	}
}

// fakeMachine is a scripted SSH server standing in for one Kevaso machine: it answers the
// commands kvoadm init --from runs, and records what is uploaded.
type fakeMachine struct {
	addr, fp string
	unit, ca string
	authKeys string
	mu       sync.Mutex
	uploads  map[string][]byte
	// A system node whose control plane is up: it lists hosts and signs.
	api    string // what it keeps in APIServerFile
	hosts  []byte
	signer *pki.CA
	signed []string // the sign-user commands it ran
}

func startMachine(t *testing.T, client ssh.PublicKey, unit, ca, authKeys string) *fakeMachine {
	t.Helper()
	m := &fakeMachine{unit: unit, ca: ca, authKeys: authKeys, uploads: map[string][]byte{}}
	hostKey, _ := newEd25519(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(k.Marshal(), client.Marshal()) {
			return nil, nil
		}
		return nil, net.ErrClosed
	}}
	cfg.AddHostKey(hostKey)
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			go m.serve(nc, cfg)
		}
	}()
	m.addr, m.fp = l.Addr().String(), ssh.FingerprintSHA256(hostKey.PublicKey())
	return m
}

func (m *fakeMachine) serve(nc net.Conn, cfg *ssh.ServerConfig) {
	defer func() { _ = nc.Close() }()
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		ch, creqs, err := nch.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = ch.Close() }()
			for req := range creqs {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(true, nil)
				var p struct{ Cmd string }
				_ = ssh.Unmarshal(req.Payload, &p)
				in, _ := io.ReadAll(ch)
				out, status := m.answer(p.Cmd, in)
				_, _ = ch.Write([]byte(out))
				st := make([]byte, 4)
				binary.BigEndian.PutUint32(st, uint32(status))
				_, _ = ch.SendRequest("exit-status", false, st)
				return
			}
		}()
	}
}

func (m *fakeMachine) answer(cmd string, in []byte) (string, int) {
	switch {
	case strings.Contains(cmd, APIServerFile):
		return m.api, 0
	case cmd == "uname -s":
		return "Linux\n", 0
	case cmd == kevasodInstalledScript: // a machine with a unit has Kevaso installed
		if m.unit != "" {
			return "yes\n", 0
		}
		return "no\n", 0
	case strings.Contains(cmd, "kevasod.service"):
		return m.unit, 0
	case cmd == caScript:
		return m.ca, 0
	case strings.Contains(cmd, "authorized_keys"):
		return m.authKeys, 0
	case cmd == "kevasod admin hosts" && m.hosts != nil:
		return string(m.hosts) + "\n", 0
	case strings.HasPrefix(cmd, "kevasod admin sign-user") && m.signer != nil:
		f := strings.Fields(cmd)
		name := strings.Trim(f[4], "'")
		cert, err := m.signer.SignCSR(in, pki.Identity{Type: "user", Name: name, Role: "cluster-admin"}, time.Now(), time.Hour)
		if err != nil {
			return err.Error(), 1
		}
		m.mu.Lock()
		m.signed = append(m.signed, cmd)
		m.mu.Unlock()
		b, _ := json.Marshal(map[string]string{"certificate": string(cert), "ca": string(m.signer.PEM)})
		return string(b) + "\n", 0
	case strings.HasPrefix(cmd, "kevasod admin"):
		return "kevasod: dial unix /run/kevaso/admin.sock: connect: no such file or directory", 1 // down
	case strings.HasPrefix(cmd, "mkdir -p /etc/kevaso"):
		return "", 0
	case strings.HasPrefix(cmd, "umask 077 && cat > "):
		path := strings.Trim(strings.Fields(cmd)[len(strings.Fields(cmd))-1], "'")
		m.mu.Lock()
		m.uploads[path] = in
		m.mu.Unlock()
		return "", 0
	}
	return "unknown command: " + cmd, 127
}

// With the control plane down, every machine named: the folder is rebuilt from what each says
// about itself, the new signing key is on each, no admin certificate is made, and it says how to
// get one and what can't be rebuilt.
func TestInitFromRebuildsTheFolderWithTheControlPlaneDown(t *testing.T) {
	home := folderEnv(t)
	key, pub := clientKeyFile(t)
	ca, err := pki.NewCA("home", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	block := AdminsBlock([]admconfig.Admin{{Name: "david", SSHKeys: []string{pubLine}}})
	cp := startMachine(t, pub, Unit(InitOptions{Name: "cp1", InternalIP: "10.0.0.1", Cluster: "home", Address: "10.0.0.1", Worker: true}), string(ca.PEM), block)
	w := startMachine(t, pub, WorkerUnit(HostAddOptions{InitOptions: InitOptions{Name: "w1"}}, "https://10.0.0.1:6443"), string(ca.PEM), block)

	var out bytes.Buffer
	o := FolderOptions{From: []string{"root@" + cp.addr, "root@" + w.addr}, SSHKey: key, Yes: true}
	if err := rebuildFolder(context.Background(), o, strings.NewReader("yes\nyes\n"), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	dir := filepath.Join(home, ".kevaso", "clusters", "home")
	kc, err := admconfig.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if kc.Server() != "https://10.0.0.1:6443" || strings.TrimSpace(kc.Shared.CA) != strings.TrimSpace(string(ca.PEM)) {
		t.Fatalf("server %q, CA %v", kc.Server(), kc.Shared.CA != "")
	}
	c1, w1 := kc.Shared.Hosts["cp1"], kc.Shared.Hosts["w1"]
	if c1.Role != admconfig.RoleFull || !c1.Silos || c1.HostKey != cp.fp || c1.Addresses[0] != "root@"+cp.addr {
		t.Fatalf("cp1: %+v", c1)
	}
	if w1.Role != admconfig.RoleWorker || w1.HostKey != w.fp {
		t.Fatalf("w1: %+v", w1)
	}
	if kc.Local.Admin != "david" || kc.SSHKey() != key || kc.Local.Certificate != "" {
		t.Fatalf("local: %+v", kc.Local)
	}
	if len(kc.Shared.Admins) != 1 || kc.Shared.Admins[0].Name != "david" {
		t.Fatalf("admins: %+v", kc.Shared.Admins)
	}
	_, signPub, err := SigningKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []*fakeMachine{cp, w} {
		if got := m.uploads[sshboot.SigningKeyPath]; !bytes.Equal(got, signPub) {
			t.Errorf("%s: the new signing key wasn't put there (%q)", m.addr, got)
		}
	}
	text := out.String()
	for _, want := range []string{
		"the control plane is down",
		"kvoadm users resign cp1 --name david --revoke-older",
		"The recovery key for secrets can't be rebuilt",
		"kvoadm kms rotate cp1 --new-recovery-key",
		"its public half is on 2 host(s)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}

	// Again: the folder is there now, and it is never overwritten.
	err = rebuildFolder(context.Background(), o, strings.NewReader("yes\nyes\n"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "a cluster folder is already at "+dir) {
		t.Fatalf("a second rebuild: %v", err)
	}
}

// One machine, and its control plane doesn't answer: it says to name every machine.
func TestInitFromOneMachineWithTheControlPlaneDown(t *testing.T) {
	folderEnv(t)
	key, pub := clientKeyFile(t)
	ca, _ := pki.NewCA("home", time.Now())
	cp := startMachine(t, pub, Unit(InitOptions{Name: "cp1", InternalIP: "10.0.0.1", Cluster: "home", Address: "10.0.0.1"}), string(ca.PEM), "")
	err := rebuildFolder(context.Background(), FolderOptions{From: []string{"root@" + cp.addr}, SSHKey: key, Yes: true}, strings.NewReader("yes\n"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "name every machine of the cluster") {
		t.Fatalf("%v", err)
	}
}

// Without a terminal and without --yes, nothing changes.
func TestInitFromNeedsAYes(t *testing.T) {
	home := folderEnv(t)
	key, pub := clientKeyFile(t)
	ca, _ := pki.NewCA("home", time.Now())
	cp := startMachine(t, pub, Unit(InitOptions{Name: "cp1", InternalIP: "10.0.0.1", Cluster: "home", Address: "10.0.0.1"}), string(ca.PEM), "")
	w := startMachine(t, pub, WorkerUnit(HostAddOptions{InitOptions: InitOptions{Name: "w1"}}, "https://10.0.0.1:6443"), string(ca.PEM), "")
	err := rebuildFolder(context.Background(), FolderOptions{From: []string{"root@" + cp.addr, "root@" + w.addr}, SSHKey: key, Name: "david"}, strings.NewReader("yes\nyes\n"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "pass --yes") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".kevaso", "clusters", "home")); err == nil {
		t.Fatal("a folder was written without a yes")
	}
	if len(cp.uploads) != 0 {
		t.Fatal("a machine was changed without a yes")
	}
}

func hostObj(name string, cp, worker bool, ssh, hostKey, apiURL string) v1.Host {
	h := v1.Host{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Host"}, ObjectMeta: meta.ObjectMeta{Name: name, Annotations: map[string]string{}}}
	if cp {
		h.Spec.Components.ControlPlane = &v1.ControlPlaneSpec{}
		h.Status.ControlPlane = &v1.ControlPlaneStatus{APIURL: apiURL}
	}
	if worker {
		h.Spec.Components.Worker = &v1.WorkerSpec{}
	}
	if ssh != "" {
		h.Annotations[AnnotationSSH] = ssh
		h.Annotations[AnnotationSSHHostKey] = hostKey
	}
	return h
}

// With the control plane up, one system node is enough: the cluster lists every host (one it
// can't say how to reach is listed with the command to add an address), a new admin certificate
// is signed with --replace, and the new signing key goes on every host it can reach, the ones not
// named included, checked against the host key the cluster pinned.
func TestInitFromRebuildsTheFolderWithTheControlPlaneUp(t *testing.T) {
	home := folderEnv(t)
	key, pub := clientKeyFile(t)
	ca, err := pki.NewCA("home", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cp := startMachine(t, pub, Unit(InitOptions{Name: "cp1", InternalIP: "10.0.0.1", Cluster: "home", Address: "10.0.0.1"}), string(ca.PEM), "")
	w := startMachine(t, pub, "[Service]\nExecStart=/usr/local/bin/kevasod worker\n", "", "") // a worker: Kevaso is installed
	hosts := []v1.Host{
		hostObj("cp1", true, false, "root@10.0.0.1:22", "SHA256:old", "https://cp1.example:6443"),
		hostObj("w1", false, true, "root@"+w.addr, w.fp, ""),
		hostObj("w2", false, true, "", "", ""),
	}
	var l struct {
		Items []v1.Host `json:"items"`
	}
	l.Items = hosts
	cp.hosts, _ = json.Marshal(l)
	cp.signer = ca
	cp.api = "https://203.0.113.9:21143\n" // the --api-server system install was given

	var out bytes.Buffer
	o := FolderOptions{From: []string{"root@" + cp.addr}, SSHKey: key, Name: "david", Yes: true}
	if err := rebuildFolder(context.Background(), o, strings.NewReader("yes\n"), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	text := out.String()
	dir := filepath.Join(home, ".kevaso", "clusters", "home")
	kc, err := admconfig.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cp.signed) != 1 || !strings.Contains(cp.signed[0], "--replace") || !strings.Contains(cp.signed[0], "'david'") {
		t.Fatalf("sign-user: %q", cp.signed)
	}
	if kc.Server() != "https://203.0.113.9:21143" || kc.Local.Certificate == "" || kc.Local.Admin != "david" {
		t.Fatalf("server %q local %+v", kc.Server(), kc.Local)
	}
	if id, err := pki.IdentityOfPEM(mustRead(t, kc.File(kc.Local.Certificate))); err != nil || id.Name != "david" {
		t.Fatalf("the admin certificate: %+v %v", id, err)
	}
	if c1 := kc.Shared.Hosts["cp1"]; c1.Role != admconfig.RoleFull || c1.Addresses[0] != "root@"+cp.addr || c1.HostKey != cp.fp {
		t.Fatalf("cp1: the address named goes first, with the host key it answered with: %+v", c1)
	}
	if w1 := kc.Shared.Hosts["w1"]; w1.Role != admconfig.RoleWorker || w1.HostKey != w.fp {
		t.Fatalf("w1: %+v", kc.Shared.Hosts["w1"])
	}
	if w2, ok := kc.Shared.Hosts["w2"]; !ok || w2.Role != admconfig.RoleWorker {
		t.Fatalf("w2: %+v", kc.Shared.Hosts)
	}
	_, signPub, _ := SigningKey(dir)
	for _, m := range []*fakeMachine{cp, w} {
		if !bytes.Equal(m.uploads[sshboot.SigningKeyPath], signPub) {
			t.Errorf("%s: no new signing key", m.addr)
		}
	}
	for _, want := range []string{
		"the 3 host(s) the cluster lists (cp1, w1, w2)",
		"w2: worker; no SSH address known: kvoadm host ssh w2 add [USER@]ADDRESS",
		"its public half is on 2 host(s)",
		"w2 not reached",
		"kvoadm host pin-signing-key w2",
		"every older certificate of david, admin or kvo's, is refused from now on",
		"The recovery key for secrets can't be rebuilt",
		"kvoadm kms rotate cp1 --new-recovery-key",
		"doesn't answer from this computer",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The admins come from the system nodes only: root on a worker could have added a key of its own
// to its block, and kvoadm admins sync would then put it on every host. The plan names each admin
// that is written, with its key's fingerprint.
func TestInitFromTakesNoAdminsFromAWorker(t *testing.T) {
	home := folderEnv(t)
	key, pub := clientKeyFile(t)
	ca, _ := pki.NewCA("home", time.Now())
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	erin, _ := newEd25519(t)
	erinLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(erin.PublicKey())))
	added, _ := newEd25519(t)
	addedLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(added.PublicKey())))
	good := []admconfig.Admin{{Name: "david", SSHKeys: []string{pubLine}}, {Name: "erin", SSHKeys: []string{erinLine}}}
	// What root on the worker wrote into its own authorized_keys.
	evil := AdminsBlock(append(slices.Clone(good), admconfig.Admin{Name: "ops", SSHKeys: []string{addedLine}}))
	cp := startMachine(t, pub, Unit(InitOptions{Name: "cp1", InternalIP: "10.0.0.1", Cluster: "home", Address: "10.0.0.1", Worker: true}), string(ca.PEM), AdminsBlock(good))
	w := startMachine(t, pub, WorkerUnit(HostAddOptions{InitOptions: InitOptions{Name: "w1"}}, "https://10.0.0.1:6443"), string(ca.PEM), evil)

	var out bytes.Buffer
	// The worker first: the first machine to name an admin used to win.
	o := FolderOptions{From: []string{"root@" + w.addr, "root@" + cp.addr}, SSHKey: key, Yes: true}
	if err := rebuildFolder(context.Background(), o, strings.NewReader("yes\nyes\n"), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	kc, err := admconfig.LoadDir(filepath.Join(home, ".kevaso", "clusters", "home"))
	if err != nil {
		t.Fatal(err)
	}
	if block := AdminsBlock(kc.Shared.Admins); strings.Contains(block, addedLine) || block != AdminsBlock(good) {
		t.Fatalf("admins: %+v, want the system node's (david, erin) and never the worker's ops", kc.Shared.Admins)
	}
	text := out.String()
	for _, want := range []string{
		"a worker's list is never taken",
		"david (you): " + ssh.FingerprintSHA256(pub),
		"erin: " + ssh.FingerprintSHA256(erin.PublicKey()),
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the plan lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, ssh.FingerprintSHA256(added.PublicKey())) {
		t.Errorf("the plan names the worker's key:\n%s", text)
	}
}

// Workers only: their admins aren't taken, and the plan says how to add them. You are still
// written, from the key you log in with.
func TestInitFromWorkersOnlyRecoversNoAdmins(t *testing.T) {
	home := folderEnv(t)
	key, pub := clientKeyFile(t)
	ca, _ := pki.NewCA("home", time.Now())
	added, _ := newEd25519(t)
	block := AdminsBlock([]admconfig.Admin{{Name: "ops", SSHKeys: []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(added.PublicKey())))}}})
	w1 := startMachine(t, pub, WorkerUnit(HostAddOptions{InitOptions: InitOptions{Name: "w1"}}, "https://10.0.0.1:6443"), string(ca.PEM), block)
	w2 := startMachine(t, pub, WorkerUnit(HostAddOptions{InitOptions: InitOptions{Name: "w2"}}, "https://10.0.0.1:6443"), string(ca.PEM), block)

	var out bytes.Buffer
	o := FolderOptions{From: []string{"root@" + w1.addr, "root@" + w2.addr}, SSHKey: key, Name: "david", Cluster: "home", Yes: true}
	if err := rebuildFolder(context.Background(), o, strings.NewReader("yes\nyes\n"), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	kc, err := admconfig.LoadDir(filepath.Join(home, ".kevaso", "clusters", "home"))
	if err != nil {
		t.Fatal(err)
	}
	if len(kc.Shared.Admins) != 1 || kc.Shared.Admins[0].Name != "david" {
		t.Fatalf("admins: %+v, want only david (the key logged in with)", kc.Shared.Admins)
	}
	for _, want := range []string{
		"the admins: not recovered",
		"kvoadm admins add NAME KEY.pub, then kvoadm admins sync",
		"david (you): " + ssh.FingerprintSHA256(pub),
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the plan lacks %q:\n%s", want, out.String())
		}
	}
}
