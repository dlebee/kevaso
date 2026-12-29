package kvoadm

// kvoadm init --from rebuilds a lost cluster folder from the machines, over SSH as root: for when
// the folder or the repository is lost, or for a teammate on a new computer who has SSH access.
//
//	kvoadm init --from [USER@]ADDRESS[:PORT] [--from …]… [--ssh-key PATH] [--name USER] [--yes]
//	            [--cluster NAME] [--cluster-dir PATH]
//
// With the control plane up, one system node is enough: its admin socket signs a new admin
// certificate (and revokes every older one of that name), and the cluster lists every host,
// which makes the inventory. With it down, --from names every machine (system nodes and
// workers), and the inventory is what each says about itself (its kevasod unit, its host key);
// no certificate can be signed then. Either way kvoadm's signing key is new, and its public half
// replaces the old one on every machine reached. The recovery key for secrets can't be rebuilt.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/admconfig"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/sshboot"
)

const rebuildUsage = "kvoadm init --from [USER@]ADDRESS[:PORT] [--from …]… [--ssh-key PATH] [--name USER] [--api-server URL] [--yes]"

// machineFacts is what one machine says about itself over SSH: its kevasod unit, the cluster
// CA it holds, the admins' block of its authorized_keys, and the host key it answered with.
type machineFacts struct {
	From    string // the --from as given
	Target  string // USER@ADDRESS:PORT it answered at
	Address string // the SSH address alone
	HostKey string // SHA256:…
	OS      string

	Name    string   // kevasod --name: the Host's name
	Role    string   // full, db-only or worker
	Silos   bool     // a full control plane that also runs silos
	Cluster string   // a control plane's --cluster
	Reach   string   // where others reach it: --external-ip, else --internal-ip, else the SSH address
	Servers []string // a worker's --server
	API     []string // a system node's APIServerFile: where the admins reach the API
	CA      string
	Admins  []admconfig.Admin
}

// apiURL is the API address of a full control plane.
func (m machineFacts) apiURL() string { return "https://" + net.JoinHostPort(m.Reach, "6443") }

// unitArgs is kevasod's arguments in a systemd unit or a launchd plist ("" when neither has
// any). Pure.
func unitArgs(text string) []string {
	if strings.Contains(text, "<plist") {
		return plistArgs(text)
	}
	return strings.Fields(execStart(text))
}

var (
	plistProgram = regexp.MustCompile(`(?s)<key>ProgramArguments</key>\s*<array>(.*?)</array>`)
	plistString  = regexp.MustCompile(`(?s)<string>(.*?)</string>`)
)

// plistArgs is kevasod's arguments in a launchd plist's ProgramArguments. Pure.
func plistArgs(plist string) []string {
	m := plistProgram.FindStringSubmatch(plist)
	if m == nil {
		return nil
	}
	var args []string
	for i, s := range plistString.FindAllStringSubmatch(m[1], -1) {
		if i == 0 { // the program
			continue
		}
		args = append(args, html.UnescapeString(s[1]))
	}
	return args
}

// readUnitFacts fills in what a kevasod unit's arguments say. Pure.
func readUnitFacts(m *machineFacts, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s: no Kevaso here (no kevasod unit): name a machine of the cluster", m.From)
	}
	flag := func(name string) string {
		for i := 1; i+1 < len(args); i++ {
			if args[i] == name {
				return args[i+1]
			}
		}
		return ""
	}
	has := func(name string) bool { return slices.Contains(args[1:], name) }
	m.Name = flag("--name")
	switch args[0] {
	case "control-plane":
		m.Cluster = flag("--cluster")
		switch {
		case has("--state-only"):
			m.Role = admconfig.RoleDBOnly
		default:
			m.Role, m.Silos = admconfig.RoleFull, has("--worker")
		}
	case "worker":
		m.Role = admconfig.RoleWorker
		m.Servers = client.SplitServers(flag("--server"))
	default:
		return fmt.Errorf("%s: kevasod runs as %q, not a control plane or a worker", m.From, args[0])
	}
	if m.Name == "" {
		return fmt.Errorf("%s: its kevasod unit names no host (--name)", m.From)
	}
	m.Reach = m.Address
	if ip := flag("--internal-ip"); ip != "" {
		m.Reach = ip
	}
	if ip := flag("--external-ip"); ip != "" {
		m.Reach = ip
	}
	return nil
}

// adminsIn reads the admins out of kvoadm's block in an authorized_keys file (each key tagged
// kevaso-admin:NAME). Pure.
func adminsIn(file string) []admconfig.Admin {
	var out []admconfig.Admin
	in := false
	for _, l := range strings.Split(file, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case t == adminsBegin:
			in = true
			continue
		case t == adminsEnd:
			in = false
			continue
		case !in || t == "":
			continue
		}
		pk, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(t))
		name, ok := strings.CutPrefix(comment, "kevaso-admin:")
		if err != nil || !ok || name == "" {
			continue
		}
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
		i := slices.IndexFunc(out, func(a admconfig.Admin) bool { return a.Name == name })
		if i < 0 {
			out = append(out, admconfig.Admin{Name: name})
			i = len(out) - 1
		}
		if !slices.Contains(out[i].SSHKeys, line) {
			out[i].SSHKeys = append(out[i].SSHKeys, line)
		}
	}
	return out
}

// adminOfKey is the admin whose key pub is ("" when none). Pure.
func adminOfKey(admins []admconfig.Admin, pub string) string {
	for _, a := range admins {
		for _, k := range a.SSHKeys {
			if authorizes(k, pub) {
				return a.Name
			}
		}
	}
	return ""
}

// APIServerFile is where a system node keeps the API URLs its admins reach the cluster at (the
// folder's server: --api-server, or the address system install used), so kvoadm init --from can
// put them back. kvoadm reset removes it with the rest of /etc/kevaso.
const APIServerFile = "/etc/kevaso/api-server"

// keepAPIServer writes the folder's server list on a system node.
func keepAPIServer(ctx context.Context, conn interface {
	Run(context.Context, string, []byte) ([]byte, error)
	Upload(context.Context, string, []byte, uint32) error
}, servers string) error {
	if servers == "" {
		return nil
	}
	if _, err := conn.Run(ctx, "install -d -m 0755 /etc/kevaso", nil); err != nil {
		return err
	}
	if err := conn.Upload(ctx, APIServerFile, []byte(servers+"\n"), 0o644); err != nil {
		return fmt.Errorf("keeping the API address on the host (%s): %w", APIServerFile, err)
	}
	return nil
}

// caScript prints the cluster CA a machine holds: a joined machine's pin, else the first
// control plane's own.
const caScript = "for f in /etc/kevaso/ca.crt /var/lib/kevaso/pki/ca.crt; do if [ -f \"$f\" ]; then cat \"$f\"; exit 0; fi; done; true"

// unitScript prints kevasod's unit: the systemd one, or the launchd plist on a Mac.
func unitScript(goos string) string {
	if goos == "darwin" {
		p := sshboot.LaunchDaemonsDir + "/" + MacLabel + ".plist"
		return "if [ -f " + p + " ]; then cat " + p + "; fi"
	}
	return "if [ -f /etc/systemd/system/kevasod.service ]; then cat /etc/systemd/system/kevasod.service; fi"
}

// learnMachine reads one machine's facts over conn.
func learnMachine(ctx context.Context, conn *sshboot.Conn, o InitOptions, from string) (machineFacts, error) {
	m := machineFacts{From: from, Address: o.Address, HostKey: conn.Fingerprint,
		Target: admconfig.Target{User: o.User, Host: o.Address, Port: o.SSHPort}.String()}
	goos, err := conn.OS(ctx)
	if err != nil {
		return m, err
	}
	m.OS = goos
	unit, err := conn.Run(ctx, unitScript(goos), nil)
	if err != nil {
		return m, fmt.Errorf("%s: reading kevasod's unit: %w", from, err)
	}
	if err := readUnitFacts(&m, unitArgs(string(unit))); err != nil {
		return m, err
	}
	ca, err := conn.Run(ctx, caScript, nil)
	if err != nil {
		return m, fmt.Errorf("%s: reading the cluster CA: %w", from, err)
	}
	if strings.TrimSpace(string(ca)) != "" {
		if _, err := client.ParseCAs(ca); err != nil {
			return m, fmt.Errorf("%s: its cluster CA doesn't parse: %w", from, err)
		}
		m.CA = string(ca)
	}
	if b, err := conn.Run(ctx, "if [ -f "+APIServerFile+" ]; then cat "+APIServerFile+"; fi", nil); err == nil {
		m.API = client.SplitServers(strings.TrimSpace(string(b)))
	}
	if keys, err := conn.Run(ctx, AuthorizedKeysRead(o.User), nil); err == nil {
		m.Admins = adminsIn(string(keys))
	}
	return m, nil
}

// rebuildPlan is what init --from will do, decided before anything changes.
type rebuildPlan struct {
	Dir      string
	Cluster  string
	Admin    string
	SSHKey   string
	Up       bool     // the control plane answers: the inventory comes from the cluster
	Signer   string   // the system node whose admin socket signs (up only)
	Hosts    []string // the hosts the cluster lists (up only)
	Machines []machineFacts
	Admins   []admconfig.Admin // what cluster.yaml's admins will be
}

// planText is what init --from prints before it asks. Pure.
func planText(p rebuildPlan) string {
	var b strings.Builder
	w := func(f string, a ...any) { _, _ = fmt.Fprintf(&b, f+"\n", a...) }
	w("kvoadm init --from rebuilds cluster %s's folder at %s:", p.Cluster, p.Dir)
	if p.Up {
		w("  • cluster.yaml: the %d host(s) the cluster lists (%s): role, SSH addresses, host key; the API addresses, the CA, the admins", len(p.Hosts), strings.Join(p.Hosts, ", "))
	} else {
		var names []string
		for _, m := range p.Machines {
			names = append(names, m.Name)
		}
		w("  • cluster.yaml: the %d machine(s) named (%s), from what each says about itself; the API addresses, the CA, the admins", len(p.Machines), strings.Join(names, ", "))
	}
	// Each admin is named with its keys: kvoadm admins sync puts these on every host.
	system := slices.ContainsFunc(p.Machines, func(m machineFacts) bool { return m.Role != admconfig.RoleWorker })
	switch {
	case !system:
		w("  • the admins: not recovered. No system node is among the machines named, and a worker's list is never taken: add each with kvoadm admins add NAME KEY.pub, then kvoadm admins sync")
	case len(p.Admins) == 0:
		w("  • the admins: none found on the system nodes named (kvoadm admins add NAME KEY.pub adds one)")
	default:
		w("  • the admins it writes (the system nodes' lists, and you; a worker's list is never taken), each with its SSH key(s):")
	}
	for _, a := range p.Admins {
		var fps []string
		for _, k := range a.SSHKeys {
			if pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k)); err == nil {
				fps = append(fps, ssh.FingerprintSHA256(pk))
			}
		}
		you := ""
		if a.Name == p.Admin {
			you = " (you)"
		}
		w("      %s%s: %s", a.Name, you, strings.Join(fps, ", "))
	}
	w("  • local.yaml: you are admin %s, logging in with %s", p.Admin, p.SSHKey)
	w("It replaces:")
	if p.Up {
		w("  • the admin certificate of %s: a new one, signed through %s's admin socket. Every older certificate of %s stops working: the lost folder's admin one, and kvo's plain one (kvoadm users resign %s --name %s --kvo makes a new one)", p.Admin, p.Signer, p.Admin, p.Signer, p.Admin)
	} else {
		w("  • the admin certificate: not now. The control plane is down, so none can be signed and the old ones of %s (admin and kvo's) still work until you replace them", p.Admin)
	}
	where := fmt.Sprintf("every host the cluster lists (%s)", strings.Join(p.Hosts, ", "))
	if !p.Up {
		where = "the machines named"
	}
	w("  • kvoadm's signing key: a new one in %s, its public half put on %s in place of the old one (%s). kevasod signed with the old key no longer installs",
		filepath.Join(p.Dir, "signing.key"), where, sshboot.SigningKeyPath)
	return b.String()
}

// confirmRebuild asks for a yes in a terminal; --yes is the yes for scripts.
func confirmRebuild(yes bool, in *bufio.Reader, stdin io.Reader, out io.Writer) error {
	if yes {
		return nil
	}
	if f, ok := stdin.(*os.File); !ok || !term.IsTerminal(int(f.Fd())) {
		return errors.New("kvoadm init --from replaces the above and can't ask without a terminal: pass --yes")
	}
	_, _ = fmt.Fprint(out, "Type yes to go on: ")
	line, _ := readLine(in)
	if strings.TrimSpace(line) != "yes" {
		return errors.New("nothing was changed")
	}
	return nil
}

// rebuildFolder is kvoadm init --from.
func rebuildFolder(ctx context.Context, o FolderOptions, stdin io.Reader, out io.Writer) error {
	say := func(f string, a ...any) { _, _ = fmt.Fprintf(out, "→ "+f+"\n", a...) }
	if o.Dir == "" {
		o.Dir = clusterDir(ctx)
	}
	home, _ := os.UserHomeDir()
	key, _, err := chooseSSHKey(o.SSHKey, "", sshKeysIn(filepath.Join(home, ".ssh")), stdin, out)
	if err != nil {
		return err
	}
	in := bufio.NewReader(stdin)

	// 1. Each machine, over SSH: what it says about itself. Nothing is changed yet.
	conns := map[string]*sshboot.Conn{}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	var machines []machineFacts
	for _, from := range o.From {
		t, err := admconfig.ParseAddress(from, "root", 22)
		if err != nil {
			return fmt.Errorf("--from %s: %w", from, err)
		}
		mo := InitOptions{User: t.User, Address: t.Host, SSHPort: t.Port, SSHKey: key, direct: true}
		conn, _, err := dialHost(ctx, mo, in, stdin, out)
		if err != nil {
			return fmt.Errorf("--from %s: %w", from, err)
		}
		m, err := learnMachine(ctx, conn, mo, from)
		if err != nil {
			_ = conn.Close()
			return err
		}
		if _, dup := conns[m.Name]; dup {
			_ = conn.Close()
			return fmt.Errorf("--from %s is host %s, named twice: give each machine once", from, m.Name)
		}
		conns[m.Name] = conn
		machines = append(machines, m)
		say("%s is host %s (%s), host key %s", m.Target, m.Name, roleText(m.Role, m.Silos), m.HostKey)
	}
	cluster, ca, err := agreeOn(machines, o.Cluster)
	if err != nil {
		return err
	}
	dir, exists, err := admconfig.ForInit(admconfig.Where{Dir: o.Dir, Cluster: cluster})
	if err != nil {
		return err
	}
	if held, err := admconfig.HeldByProxy(dir, []byte(ca)); err != nil {
		return err
	} else if held != "" {
		return fmt.Errorf("a program on this machine holds an admin sign-in for this cluster or folder (%s): kvoadm init --from writes no admin credential of its own beside it. Remove that file first to rebuild the folder with one", held)
	}
	if exists {
		return fmt.Errorf("a cluster folder is already at %s (%s): kvoadm init --from makes a new one. Move that one away, or rebuild elsewhere with --cluster-dir PATH",
			dir, admconfig.SharedFile)
	}

	// 2. Who you are: --name, else the admin your key belongs to, else your login.
	pub := publicKeyOf(key)
	var admins []admconfig.Admin
	for _, m := range machines {
		if m.Role == admconfig.RoleWorker { // a worker's root could have added a key of its own
			continue
		}
		for _, a := range m.Admins {
			if !slices.ContainsFunc(admins, func(x admconfig.Admin) bool { return x.Name == a.Name }) {
				admins = append(admins, a)
			}
		}
	}
	name := o.Name
	if name == "" {
		name = adminOfKey(admins, pub)
	}
	if name == "" {
		if u, err := user.Current(); err == nil {
			name = strings.ToLower(u.Username)
		}
	}
	if err := (pki.Identity{Type: "user", Name: name, Role: "cluster-admin"}).Validate(); err != nil {
		return fmt.Errorf("admin name %q: %w (pass --name USER)", name, err)
	}
	if pub != "" && !slices.ContainsFunc(admins, func(x admconfig.Admin) bool { return x.Name == name }) {
		admins = append(admins, admconfig.Admin{Name: name, SSHKeys: []string{pub}})
	}

	// 3. Is the control plane up? A full system node lists the cluster's hosts through its admin
	// socket. Read only: nothing is changed before the yes.
	plan := rebuildPlan{Dir: dir, Cluster: cluster, Admin: name, SSHKey: key, Machines: machines, Admins: admins}
	var hosts []v1.Host
	var downWhy error
	for _, m := range machines {
		if m.Role != admconfig.RoleFull {
			continue
		}
		hs, err := hostsOverSSH(ctx, conns[m.Name])
		if err != nil {
			downWhy = fmt.Errorf("%s: %w", m.Name, err)
			continue
		}
		plan.Up, plan.Signer, hosts = true, m.Name, hs
		for i := range hs {
			plan.Hosts = append(plan.Hosts, hs[i].Name)
		}
		break
	}
	if !plan.Up && len(machines) == 1 {
		why := "it isn't a full system node"
		if downWhy != nil {
			why = downWhy.Error()
		}
		return fmt.Errorf("the control plane doesn't answer on %s (%s): if it is down, name every machine of the cluster, system nodes and workers: kvoadm init --from %s --from WORKER …",
			machines[0].From, why, machines[0].From)
	}
	_, _ = fmt.Fprint(out, "\n"+planText(plan)+"\n")
	if err := confirmRebuild(o.Yes, in, stdin, out); err != nil {
		return err
	}

	kc := admconfig.NewDir(dir, cluster)
	kc.Shared.CA = ca
	kc.Local.Admin, kc.Local.SSHKey = name, key
	for _, a := range admins { // exactly the ones the plan named
		_ = kc.SetAdmin(a.Name, a.SSHKeys...)
	}

	// 4. The inventory and, with the control plane up, the new admin certificate.
	if plan.Up {
		if err := rebuildFromCluster(ctx, kc, conns[plan.Signer], machines, hosts, plan.Signer, say); err != nil {
			return err
		}
	} else {
		rebuildFromMachines(kc, machines)
	}
	switch stored := storedAPI(machines); {
	case len(o.APIServers) > 0:
		kc.Shared.Server = strings.Join(o.APIServers, ",")
	case len(stored) > 0: // what the admins used, kept on the system nodes at install
		kc.Shared.Server = strings.Join(stored, ",")
	}
	if err := kc.Save(); err != nil {
		return err
	}
	say("cluster folder %s written for cluster %s: %d host(s)", kc.Folder(), cluster, len(kc.HostNames()))
	for _, h := range kc.HostNames() {
		sh := kc.Shared.Hosts[h]
		at := strings.Join(sh.Addresses, ", ")
		if at == "" {
			at = "no SSH address known: kvoadm host ssh " + h + " add [USER@]ADDRESS"
		}
		say("  %s: %s; %s", h, roleText(sh.Role, sh.Silos), at)
	}

	// 5. A new signing key, its public half on every machine.
	_, signPub, err := SigningKey(kc.Folder())
	if err != nil {
		return err
	}
	pinned, missed := pinEverywhere(ctx, kc, hosts, conns, signPub, key, stdin, out)
	say("new signing key %s: its public half is on %d host(s)", filepath.Join(kc.Folder(), "signing.key"), pinned)
	for _, m := range missed {
		say("  %s not reached (%s): once it is, run kvoadm host pin-signing-key %s", m[0], m[1], m[0])
	}

	// 6. The API, from here, with the new certificate.
	if plan.Up {
		if err := checkAPI(ctx, kc); err != nil {
			say("the API at %s doesn't answer from this computer (%v): if the cluster is published at another address (a name, a load balancer, a forwarded port), put it in server: in %s",
				kc.Server(), err, kc.SharedPath())
		} else {
			say("the API at %s answers with the new admin certificate. Try: kvoadm host list", kc.Server())
		}
	}

	// 7. The rest, said plainly.
	if inRepo, err := kc.EnsureGitignore(); err == nil && inRepo {
		say("%s keeps local.yaml and the keys out of git: commit cluster.yaml and .gitignore", filepath.Join(kc.Folder(), ".gitignore"))
	}
	if plan.Up {
		if p, err := adminKvoConfig(kc); err == nil {
			say("kvo as the admin: kvoadm kvo ARGS… (or KVO_CONFIG=%s kvo ARGS…)", p)
		}
	} else {
		say("no admin certificate yet: the control plane is down. Once it is up, run kvoadm users resign %s --name %s --revoke-older (it also revokes the old ones, admin and kvo's), then kvoadm host sync for any host not named here",
			firstFull(machines), name)
	}
	_, _ = fmt.Fprintf(out, `
The recovery key for secrets can't be rebuilt: no machine keeps it (system install showed it
once). If you still have it, keep it offline as before. If it is lost too, make a new one while
the cluster is healthy:

    kvoadm kms rotate %s --new-recovery-key

`, firstFull(machines))
	return nil
}

// agreeOn checks the machines are of one cluster and returns its name and CA. A worker doesn't
// know its cluster's name: --cluster gives it when no control plane is named. Pure.
func agreeOn(machines []machineFacts, flag string) (cluster, ca string, err error) {
	for _, m := range machines {
		if m.Cluster != "" {
			if cluster != "" && m.Cluster != cluster {
				return "", "", fmt.Errorf("%s is of cluster %s, %s of cluster %s: name the machines of one cluster", m.Name, m.Cluster, machines[0].Name, cluster)
			}
			cluster = m.Cluster
		}
		if m.CA != "" {
			if ca != "" && strings.TrimSpace(m.CA) != strings.TrimSpace(ca) {
				return "", "", fmt.Errorf("%s trusts another cluster CA than the other machines: name the machines of one cluster", m.Name)
			}
			ca = m.CA
		}
	}
	switch {
	case flag != "" && cluster != "" && flag != cluster:
		return "", "", fmt.Errorf("--cluster %s, but the machines are of cluster %s", flag, cluster)
	case cluster == "" && flag == "":
		return "", "", errors.New("the machines named are workers, which don't know their cluster's name: name a system node too, or pass --cluster NAME")
	case cluster == "":
		cluster = flag
	}
	if ca == "" {
		return "", "", errors.New("no machine named holds the cluster CA (/etc/kevaso/ca.crt or /var/lib/kevaso/pki/ca.crt): name a system node")
	}
	return cluster, ca, nil
}

// storedAPI is the API URLs the system nodes named keep (APIServerFile), in order, once each.
// Pure.
func storedAPI(machines []machineFacts) []string {
	var out []string
	for _, m := range machines {
		for _, u := range m.API {
			if !slices.Contains(out, u) {
				out = append(out, u)
			}
		}
	}
	return out
}

// firstFull is the first full control plane among the machines, by name (SYSTEM-NODE if none).
func firstFull(machines []machineFacts) string {
	for _, m := range machines {
		if m.Role == admconfig.RoleFull {
			return m.Name
		}
	}
	return "SYSTEM-NODE"
}

// rebuildFromCluster signs a new admin certificate on the system node (revoking every older one
// of that name), stores it in the folder, and writes the inventory from the cluster's hosts and
// the API addresses the system nodes report.
func rebuildFromCluster(ctx context.Context, kc *admconfig.Config, conn *sshboot.Conn, machines []machineFacts, hosts []v1.Host, signer string, say func(string, ...any)) error {
	keyPEM, certPEM, caPEM, err := signUserOverSSHOpts(ctx, conn, kc.Local.Admin, "", true)
	if err != nil {
		return fmt.Errorf("signing a new admin certificate on %s: %w (nothing was written)", signer, err)
	}
	if strings.TrimSpace(string(caPEM)) != strings.TrimSpace(kc.Shared.CA) {
		return fmt.Errorf("%s signed with another CA than the one it holds on disk: nothing was written", signer)
	}
	if err := kc.WriteCredentials(caPEM, certPEM, keyPEM); err != nil {
		return err
	}
	if cert, err := pki.ParseCertificatePEM(certPEM); err == nil {
		say("new admin certificate for %s (valid until %s); every older certificate of %s, admin or kvo's, is refused from now on",
			kc.Local.Admin, cert.NotAfter.UTC().Format("2006-01-02"), kc.Local.Admin)
	}
	SyncInventory(kc, hosts)
	for _, m := range machines { // the address you named answered: it goes first
		kc.RecordHost(m.Name, m.Target, m.HostKey)
	}
	servers := apiServers(hosts)
	if len(servers) == 0 {
		for _, m := range machines {
			if m.Name == signer {
				servers = []string{m.apiURL()}
			}
		}
	}
	for _, s := range servers {
		kc.AddServer(s)
	}
	return nil
}

// hostsOverSSH lists the cluster's Hosts through a system node's admin socket.
func hostsOverSSH(ctx context.Context, conn runner) ([]v1.Host, error) {
	b, err := conn.Run(ctx, "kevasod admin hosts", nil)
	if err != nil {
		return nil, err
	}
	var l client.List
	if err := json.Unmarshal(lastLine(b), &l); err != nil {
		return nil, fmt.Errorf("kevasod admin hosts: %w", err)
	}
	var out []v1.Host
	for _, raw := range l.Items {
		obj, _, err := v1.Decode(raw)
		if err != nil {
			return nil, err
		}
		h, ok := obj.(*v1.Host)
		if !ok {
			return nil, fmt.Errorf("kevasod admin hosts: a %T in the list", obj)
		}
		out = append(out, *h)
	}
	return out, nil
}

// checkAPI calls the API the folder names, as the folder's admin.
func checkAPI(ctx context.Context, kc *admconfig.Config) error {
	c, err := kc.Client()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, err = c.List(ctx, "Host", "")
	return err
}

// rebuildFromMachines writes the inventory from what each machine said: its role, the address
// it answered at, its host key, and the API addresses (the full control planes', else those the
// workers dial). Pure.
func rebuildFromMachines(kc *admconfig.Config, machines []machineFacts) {
	var servers []string
	for _, m := range machines {
		kc.RecordHost(m.Name, m.Target, m.HostKey)
		kc.SetRole(m.Name, m.Role, m.Silos)
		if m.Role == admconfig.RoleFull {
			servers = append(servers, m.apiURL())
		}
	}
	if len(servers) == 0 {
		for _, m := range machines {
			servers = append(servers, m.Servers...)
		}
	}
	for _, s := range servers {
		kc.AddServer(s)
	}
}

// pinEverywhere puts the signing key's public half on every host: through the connections
// already open, else over SSH at the host's addresses with the host key the cluster pinned. It
// returns how many took it, and the ones that didn't (name, why), sorted.
func pinEverywhere(ctx context.Context, kc *admconfig.Config, hosts []v1.Host, conns map[string]*sshboot.Conn, pub []byte, key string, stdin io.Reader, out io.Writer) (int, [][2]string) {
	byName := map[string]*v1.Host{}
	for i := range hosts {
		byName[hosts[i].Name] = &hosts[i]
	}
	n := 0
	var missed [][2]string
	for _, name := range kc.HostNames() {
		conn := conns[name]
		if conn == nil {
			h := byName[name]
			if h == nil {
				h = &v1.Host{}
				h.Name = name
			}
			c, _, err := dialHostAt(ctx, kc, h, InitOptions{SSHKey: key, SSHPort: 22}, stdin, out)
			if err != nil {
				missed = append(missed, [2]string{name, err.Error()})
				continue
			}
			defer func() { _ = c.Close() }()
			conn = c
		}
		switch pinned, err := pinIfInstalled(ctx, conn, pub); {
		case err != nil:
			missed = append(missed, [2]string{name, err.Error()})
		case !pinned:
			_, _ = fmt.Fprintf(out, "→ %s has no Kevaso installed: nothing pinned there (kvoadm system install or worker install pins the key)\n", name)
		default:
			n++
		}
	}
	sort.Slice(missed, func(i, j int) bool { return missed[i][0] < missed[j][0] })
	return n, missed
}

// kevasodInstalledScript prints yes where kevasod is installed: its binary, its systemd unit, or
// a Mac's launchd plist.
const kevasodInstalledScript = "if [ -e /usr/local/bin/kevasod ] || [ -e /etc/systemd/system/kevasod.service ] || [ -e " +
	sshboot.LaunchDaemonsDir + "/" + MacLabel + ".plist ]; then echo yes; else echo no; fi"

// pinIfInstalled puts the signing key's public half on a host that runs Kevaso, and leaves a
// machine without it (reset, or never installed) as it is: writing /etc/kevaso there left a file
// on a machine the reset had cleaned. It reports whether it pinned.
func pinIfInstalled(ctx context.Context, conn interface {
	Run(context.Context, string, []byte) ([]byte, error)
	PinSigningKey(context.Context, []byte) error
}, pub []byte) (bool, error) {
	b, err := conn.Run(ctx, kevasodInstalledScript, nil)
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(string(lastLine(b))) != "yes" {
		return false, nil
	}
	return true, conn.PinSigningKey(ctx, pub)
}

// pinSigningKeyCmd: kvoadm host pin-signing-key HOST. The cluster folder's signing key's public
// half, put on the host in place of whatever it pinned (after kvoadm init --from made a new key
// and couldn't reach this host).
func pinSigningKeyCmd(ctx context.Context, args []string, stdin io.Reader, out io.Writer) error {
	o, err := parseTarget(args)
	if err != nil {
		return fmt.Errorf("%w: kvoadm host pin-signing-key HOST|[USER@]ADDRESS", err)
	}
	kc, err := loadCluster(ctx, clusterName(ctx))
	if err != nil {
		return err
	}
	if !fileExists(filepath.Join(kc.Folder(), "signing.key")) {
		return fmt.Errorf("%s has no signing.key: it is made by kvoadm system install or kvoadm init --from, never here", kc.Folder())
	}
	_, pub, err := SigningKey(kc.Folder())
	if err != nil {
		return err
	}
	conn, _, err := dialHost(ctx, o, bufio.NewReader(stdin), stdin, out)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.PinSigningKey(ctx, pub); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "→ %s now verifies kevasod against %s's signing key (%s)\n", o.Address, kc.Cluster(), sshboot.SigningKeyPath)
	return nil
}
