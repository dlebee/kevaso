package kvoadm

// The cluster folder comes first (internal/admconfig): kvoadm init makes it and records your SSH
// key in it, touching no machine, and every later command reads the key, the hosts' addresses and
// their host keys from it.
//
//	kvoadm init [--ssh-key PATH] [--cluster NAME] [--cluster-dir PATH]
//	kvoadm host sync                                   refresh the folder's hosts from the cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/charmbracelet/huh"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/admconfig"
)

// FolderOptions are kvoadm init's flags.
type FolderOptions struct {
	SSHKey  string // --ssh-key: your private key
	Cluster string // --cluster: the cluster's name
	Dir     string // --cluster-dir: where the folder is
	// Rebuilding a lost folder from the machines (rebuild.go).
	From       []string // --from [USER@]ADDRESS[:PORT], repeated
	Name       string   // --name: the admin you are
	Yes        bool     // --yes: no question
	APIServers []string // --api-server URL: where this computer reaches the API, when not where the system nodes say
}

const initUsage = "kvoadm init [--ssh-key PATH] [--cluster NAME] [--cluster-dir PATH], or to rebuild a lost folder: " + rebuildUsage

// parseFolderInit reads kvoadm init's flags. Pure.
func parseFolderInit(args []string) (FolderOptions, error) {
	var o FolderOptions
	for i := 0; i < len(args); i++ {
		a := args[i]
		var dst *string
		var from string
		switch a {
		case "--yes":
			o.Yes = true
			continue
		case "--from":
			dst = &from
		case "--name":
			dst = &o.Name
		case "--api-server":
			dst = &from
		case "--ssh-key":
			dst = &o.SSHKey
		case "--cluster":
			dst = &o.Cluster
		case "--cluster-dir":
			dst = &o.Dir
		default:
			if strings.HasPrefix(a, "-") {
				return o, fmt.Errorf("unknown flag %s: kvoadm init makes the cluster folder and touches no machine (%s); the machine's flags go to kvoadm system install", a, initUsage)
			}
			return o, fmt.Errorf("kvoadm init takes no machine: it makes the cluster folder (%s). Then install the first machine: kvoadm system install --host %s --kevasod PATH", initUsage, a)
		}
		if i+1 >= len(args) {
			return o, fmt.Errorf("%s needs a value", a)
		}
		i++
		*dst = args[i]
		switch a {
		case "--from":
			o.From = append(o.From, from)
		case "--api-server":
			if !strings.HasPrefix(from, "https://") {
				return o, fmt.Errorf("--api-server %s: an https:// URL", from)
			}
			o.APIServers = append(o.APIServers, from)
		}
	}
	if len(o.From) == 0 && (o.Name != "" || o.Yes || len(o.APIServers) > 0) {
		return o, fmt.Errorf("--name, --yes and --api-server go with --from, when rebuilding a lost folder from the machines (%s)", rebuildUsage)
	}
	if o.Cluster != "" && (strings.ContainsAny(o.Cluster, "/\\ \t") || strings.HasPrefix(o.Cluster, ".")) {
		return o, fmt.Errorf("--cluster %q: a name, one word (the folder's place is --cluster-dir PATH)", o.Cluster)
	}
	return o, nil
}

// initFolder is kvoadm init: the cluster folder (cluster.yaml and local.yaml) with your SSH key
// in local.yaml. It touches no machine.
func initFolder(ctx context.Context, o FolderOptions, stdin io.Reader, out io.Writer) error {
	say := func(f string, a ...any) { _, _ = fmt.Fprintf(out, "→ "+f+"\n", a...) }
	if o.Dir == "" {
		o.Dir = clusterDir(ctx)
	}
	dir, exists, err := admconfig.ForInit(admconfig.Where{Dir: o.Dir, Cluster: o.Cluster})
	if err != nil {
		return err
	}
	var kc *admconfig.Config
	if exists {
		if kc, err = admconfig.LoadDir(dir); err != nil {
			return err
		}
	} else {
		name := o.Cluster
		if name == "" {
			if name = os.Getenv(admconfig.EnvCluster); name == "" {
				name = admconfig.DefaultCluster
			}
		}
		kc = admconfig.NewDir(dir, name)
	}
	home, _ := os.UserHomeDir()
	key, kept, err := chooseSSHKey(o.SSHKey, kc.SSHKey(), sshKeysIn(filepath.Join(home, ".ssh")), stdin, out)
	if err != nil {
		return err
	}
	if err := kc.Update(func(c *admconfig.Config) error { c.Local.SSHKey = key; return nil }); err != nil {
		return err
	}
	if exists {
		say("cluster folder %s (cluster %s) was already there: its cluster.yaml is kept", kc.Folder(), kc.Cluster())
	} else {
		say("cluster folder %s made for cluster %s: cluster.yaml is the team's (never a secret), local.yaml is this machine's", kc.Folder(), kc.Cluster())
	}
	if kept {
		say("SSH key %s kept (%s); another one: kvoadm init --ssh-key PATH", key, kc.LocalPath())
	} else {
		say("SSH key %s recorded in %s: no command needs --ssh-key from here on", key, kc.LocalPath())
	}
	inRepo, err := kc.EnsureGitignore()
	switch {
	case err != nil:
		say("couldn't write %s (%v): keep %s out of git yourself", filepath.Join(kc.Folder(), ".gitignore"), err, admconfig.LocalFile)
	case inRepo:
		say("%s keeps local.yaml and the other private files out of git: commit cluster.yaml and .gitignore", filepath.Join(kc.Folder(), ".gitignore"))
	default:
		say("if you keep this folder in git, commit cluster.yaml only: local.yaml and the keys beside it must be ignored (the folder's .gitignore names them)")
	}
	switch {
	case kc.Server() == "":
		say("next, the first machine: kvoadm system install --host [USER@]ADDRESS --kevasod PATH")
	case kc.Local.Certificate == "":
		say("next, your admin certificate: kvoadm users resign HOST --name YOU")
	}
	return nil
}

// sshKeysIn lists the private keys in dir: the files that have a .pub beside them. Sorted.
func sshKeysIn(dir string) []string {
	pubs, _ := filepath.Glob(filepath.Join(dir, "*.pub"))
	var out []string
	for _, pub := range pubs {
		priv := strings.TrimSuffix(pub, ".pub")
		if st, err := os.Stat(priv); err == nil && st.Mode().IsRegular() {
			out = append(out, priv)
		}
	}
	sort.Strings(out)
	return out
}

// errInitNoTerminal is init without --ssh-key where it can't ask.
var errInitNoTerminal = errors.New("which SSH key? kvoadm init can't ask without a terminal: pass --ssh-key PATH (your private key, the one whose .pub is on the machines)")

// chooseSSHKey is the key kvoadm init records: --ssh-key, else the one the folder already has
// (kept), else, in a terminal, one of the keys found in ~/.ssh (asked: the only one is proposed).
// Without a terminal it never asks.
func chooseSSHKey(flag, have string, found []string, stdin io.Reader, out io.Writer) (key string, kept bool, err error) {
	if flag != "" {
		key, err := checkSSHKey(flag)
		return key, false, err
	}
	if have != "" {
		return have, true, nil
	}
	f, ok := stdin.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return "", false, errInitNoTerminal
	}
	switch len(found) {
	case 0:
		return "", false, errors.New("no SSH key in ~/.ssh (a private key with its .pub beside it): make one with ssh-keygen -t ed25519, or pass --ssh-key PATH")
	case 1:
		use := true
		q := huh.NewConfirm().Title("Use " + found[0] + " to log in to this cluster's machines?").
			Description("The only key in ~/.ssh. Its path goes in local.yaml, on this machine only.").
			Affirmative("Use it").Negative("No").Value(&use)
		if err := huh.NewForm(huh.NewGroup(q)).WithInput(f).WithOutput(out).Run(); err != nil {
			return "", false, err
		}
		if !use {
			return "", false, errors.New("no SSH key chosen: pass --ssh-key PATH")
		}
		key = found[0]
	default:
		opts := make([]huh.Option[string], 0, len(found))
		for _, k := range found {
			opts = append(opts, huh.NewOption(k, k))
		}
		q := huh.NewSelect[string]().Title("Which SSH key logs in to this cluster's machines?").
			Description("Its path goes in local.yaml, on this machine only.").Options(opts...).Value(&key)
		if err := huh.NewForm(huh.NewGroup(q)).WithInput(f).WithOutput(out).Run(); err != nil {
			return "", false, err
		}
	}
	key, err = checkSSHKey(key)
	return key, false, err
}

// checkSSHKey returns path made absolute, once it reads as an SSH private key (one with a
// passphrase included).
func checkSSHKey(path string) (string, error) {
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, path[2:])
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(abs)
	if err != nil {
		return "", fmt.Errorf("--ssh-key %s: %w", path, err)
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey(b); err == nil {
		return "", fmt.Errorf("--ssh-key %s is a public key: give the private one (the same path without .pub)", path)
	}
	var missing *ssh.PassphraseMissingError
	if _, err := ssh.ParsePrivateKey(b); err != nil && !errors.As(err, &missing) {
		return "", fmt.Errorf("--ssh-key %s is not an SSH private key (%v): make one with ssh-keygen -t ed25519", path, err)
	}
	return abs, nil
}

// errNoSSHKey is what a command that logs in to a machine says when it has no key: none on the
// command line, none in the cluster folder.
func errNoSSHKey() error {
	return errors.New("no SSH key to log in with: run kvoadm init (it records your key in the cluster folder, once), or pass --ssh-key PATH")
}

// clusterDirKey carries --cluster-dir to wherever the cluster folder is read.
type clusterDirKey struct{}

func withClusterDir(ctx context.Context, dir string) context.Context {
	return context.WithValue(ctx, clusterDirKey{}, dir)
}

// clusterDir is the --cluster-dir a command was run with ("" when none).
func clusterDir(ctx context.Context) string {
	dir, _ := ctx.Value(clusterDirKey{}).(string)
	return dir
}

// takeClusterDir removes --cluster-dir PATH from args. For kvoadm kvo, whose arguments are kvo's
// own, only the ones before the kvo command are read.
func takeClusterDir(args []string) ([]string, string, error) {
	leading := len(args)
	if len(args) > 0 && args[0] == "kvo" {
		leading = 1
		for leading+1 < len(args) && (args[leading] == "--cluster" || args[leading] == "--cluster-dir") {
			leading += 2
		}
	}
	var rest []string
	var dir string
	for i := 0; i < len(args); i++ {
		if i < leading && args[i] == "--cluster-dir" {
			if i+1 >= len(args) {
				return nil, "", errors.New("--cluster-dir needs a value: the cluster folder's path")
			}
			dir = args[i+1]
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	return rest, dir, nil
}

// hostRole is a Host's role as the inventory names it, and whether a full control plane also runs
// silos. Pure.
func hostRole(h *v1.Host) (role string, silos bool) {
	cp, w := h.Spec.Components.ControlPlane, h.Spec.Components.Worker
	switch {
	case cp != nil && cp.StateOnly:
		return admconfig.RoleDBOnly, false
	case cp != nil:
		return admconfig.RoleFull, w != nil
	case w != nil:
		return admconfig.RoleWorker, false
	}
	return "", false
}

// roleText is a role as kvoadm prints it.
func roleText(role string, silos bool) string {
	switch {
	case role == "":
		return "no role"
	case silos:
		return role + ", runs silos"
	}
	return role
}

// SyncInventory makes the folder's hosts match the cluster's: a host the folder lacks is added, one
// the cluster no longer has is dropped, and each one's role, recorded SSH address and host key
// are brought up to date. Addresses the team added by hand stay. It returns one line per change.
// Pure: it changes cfg only.
func SyncInventory(cfg *admconfig.Config, hosts []v1.Host) []string {
	var lines []string
	seen := map[string]bool{}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })
	for i := range hosts {
		h := &hosts[i]
		seen[h.Name] = true
		role, silos := hostRole(h)
		old, had := cfg.Shared.Hosts[h.Name]
		cfg.SetRole(h.Name, role, silos)
		target := ""
		if user, addr, port, ok := sshTarget(h); ok {
			target = admconfig.Target{User: user, Host: addr, Port: port}.String()
		}
		newAddr := target != "" && !slices.Contains(old.Addresses, target)
		if newAddr {
			cur := cfg.Shared.Hosts[h.Name]
			cur.Addresses = append(cur.Addresses, target) // after the team's own: theirs are tried first
			cfg.Shared.Hosts[h.Name] = cur
		}
		key := h.Annotations[AnnotationSSHHostKey]
		if key != "" {
			cfg.RecordHost(h.Name, "", key)
		}
		switch {
		case !had:
			at := target
			if at == "" {
				at = "no SSH address recorded: kvoadm host ssh " + h.Name + " add [USER@]ADDRESS"
			}
			lines = append(lines, fmt.Sprintf("%s: added (%s; %s)", h.Name, roleText(role, silos), at))
		default:
			if old.Role != role || old.Silos != silos {
				lines = append(lines, fmt.Sprintf("%s: role %s, was %s", h.Name, roleText(role, silos), roleText(old.Role, old.Silos)))
			}
			if newAddr {
				lines = append(lines, fmt.Sprintf("%s: address %s added", h.Name, target))
			}
			if key != "" && old.HostKey != key {
				lines = append(lines, fmt.Sprintf("%s: host key %s", h.Name, key))
			}
		}
	}
	for _, name := range cfg.HostNames() {
		if !seen[name] {
			cfg.ForgetHost(name)
			lines = append(lines, fmt.Sprintf("%s: removed (the cluster has no such host)", name))
		}
	}
	for name := range cfg.Local.Hosts {
		if !seen[name] {
			cfg.ForgetHost(name)
		}
	}
	return lines
}

// hostSync: kvoadm host sync [--cluster NAME]. It reads the cluster's hosts and brings the
// folder's inventory up to date. It writes cluster.yaml and nothing else: no machine is touched.
func hostSync(ctx context.Context, args []string, out io.Writer) error {
	args, cluster, err := takeCluster(args)
	if err != nil {
		return err
	}
	if len(args) > 0 {
		return fmt.Errorf("host sync takes no argument (got %q): kvoadm host sync [--cluster NAME]", args[0])
	}
	c, kc, err := adminClient(ctx, cluster)
	if err != nil {
		return err
	}
	hosts, err := listHosts(ctx, c)
	if err != nil {
		return err
	}
	var lines []string
	if err := kc.Update(func(cfg *admconfig.Config) error { lines = SyncInventory(cfg, hosts); return nil }); err != nil {
		return err
	}
	for _, l := range lines {
		_, _ = fmt.Fprintf(out, "→ %s\n", l)
	}
	if len(lines) == 0 {
		_, _ = fmt.Fprintf(out, "→ %s already matches the cluster: %d host(s), nothing changed\n", kc.SharedPath(), len(hosts))
		return nil
	}
	_, _ = fmt.Fprintf(out, "→ %s updated from the cluster: %d host(s). No machine was touched; commit the file for the team\n", kc.SharedPath(), len(hosts))
	return nil
}

// Unlisted are the cluster's hosts the folder's inventory doesn't have. Pure.
func Unlisted(cfg *admconfig.Config, hosts []v1.Host) []string {
	var out []string
	for i := range hosts {
		if _, ok := cfg.Shared.Hosts[hosts[i].Name]; !ok {
			out = append(out, hosts[i].Name)
		}
	}
	sort.Strings(out)
	return out
}

// noteUnlisted prints one line when the cluster has hosts the folder doesn't.
func noteUnlisted(cfg *admconfig.Config, hosts []v1.Host, out io.Writer) {
	if cfg == nil {
		return
	}
	if names := Unlisted(cfg, hosts); len(names) > 0 {
		_, _ = fmt.Fprintf(out, "→ the cluster has %d host(s) this folder doesn't list (%s): kvoadm host sync records them\n", len(names), strings.Join(names, ", "))
	}
}

// recordHost notes in the folder's inventory a host kvoadm set up or changed: its role, and,
// when it logged in to it, the address it used and the host key it saw.
func recordHost(cfg *admconfig.Config, name, role string, silos bool, target, hostKey string, say func(string, ...any)) {
	if cfg == nil {
		return
	}
	if err := cfg.Update(func(c *admconfig.Config) error {
		c.RecordHost(name, target, hostKey)
		c.SetRole(name, role, silos)
		return nil
	}); err != nil {
		say("couldn't record %s in %s (%v): kvoadm host sync does it", name, cfg.SharedPath(), err)
	}
}
