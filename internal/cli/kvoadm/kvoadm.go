// Package kvoadm is the operator CLI. Setting up a cluster starts from a folder
// (https://dlebee.github.io/kevaso-docs/setup/prepare/), then a few explicit steps, each one doing
// one thing:
//
//	kvoadm init [--ssh-key PATH] [--cluster NAME] [--cluster-dir PATH]  the cluster folder, with your SSH
//	                                                                    key in it. It touches no machine.
//	kvoadm init --from [USER@]ADDRESS [--from …]… [--name USER] [--yes] a lost folder, rebuilt from the
//	                                                                    machines (rebuild.go)
//	kvoadm system install --host HOST [--host HOST]… --kevasod PATH     the control plane, on 1 host or on 3 or
//	             [--api-server URL] [--user NAME]                       more (system.go): your kvo context, the
//	                                                                    recovery key. HOST is
//	                                                                    [NAME=][USER@]ADDRESS[:PORT][,db-only]…
//	kvoadm system add --host HOST [--host HOST]… --kevasod PATH         more system nodes, later
//	             [--store sqlite|etcd]                                  one host: etcd is ready for more
//	             [--replace-unit]                                       write the unit from this run's flags only.
//	                                                                    Without it, a second install keeps the
//	                                                                    installed --name, addresses,
//	                                                                    --etcd-peer-listen and --join, and
//	                                                                    refuses a different value.
//	             [--internal-ip IP] [--external-ip IP]                  the machine's addresses (neither:
//	                                                                    the SSH address, as internal)
//	kvoadm host enable-worker HOST|[USER@]ADDRESS [--runtime R]… [--loop-storage SIZE]
//	                                                                    the same machine runs silos too
//	kvoadm worker install --host [NAME=][USER@]ADDRESS --kevasod PATH …    another machine, to run silos: its
//	                                                                    runtimes and storage are proposed from
//	                                                                    what's on it (workerinstall.go, detect.go)
//	             [--internal-ip IP] [--external-ip IP]
//	kvoadm host list | sync | drain NAME | uncordon NAME              list: both IPs of every host;
//	                                                                    sync: the folder's hosts, from the cluster
//	kvoadm users invite NAME [-n NS --role role/NAME|clusterrole/NAME | --cluster-role NAME] | list | disable NAME | resign [USER@]ADDRESS --name USER
//	kvoadm kms rotate [USER@]ADDRESS [--new-recovery-key]
//	kvoadm reset HOST|[USER@]ADDRESS [--yes] [--force] [--wipe-storage]
//	                                                                    take Kevaso off a machine again
//
// kvoadm logs in with the SSH key the cluster folder records (kvoadm init; --ssh-key PATH on a
// command overrides it), checking the machine's host key against the fingerprint you give
// (--host-key), the one the folder holds for the host, or asking you to confirm it. --password
// instead logs in with a password once and adds kvoadm's own key for next time. It changes
// nothing else about logging in unless asked: --disable-password-login (keys only),
// --change-root-password (a random one nobody knows), or, in a terminal without those flags, a
// question for each (--no-extra-hardening: don't ask). Before changing anything, system install
// and worker install read the machine and show what they found, stopping on anything that won't work;
// --dry-run stops right there. kevasod is installed only after its signature verifies on the host
// (E018). system install --worker is system install and enable-worker in one go.
package kvoadm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"debug/elf"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/huh"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/admconfig"
	"kevaso.com/core/internal/etcd"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/sshboot"
)

// Run runs one kvoadm command and returns its exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// --cluster-dir is the cluster folder itself, on any command (admconfig.Locate has the order).
	if len(args) == 0 || args[0] != "init" {
		rest, dir, err := takeClusterDir(args)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
			return 2
		}
		args, ctx = rest, withClusterDir(ctx, dir)
	}
	// --cluster picks the cluster folder by name. Commands that take a machine's address carry it
	// in ctx; the rest parse it themselves, and init's --cluster names the new cluster.
	if addressCommand(args) {
		rest, name, err := takeCluster(args)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
			return 2
		}
		args, ctx = rest, withCluster(ctx, name)
	}
	if len(args) > 0 && args[0] == "host" {
		if err := hostCmd(ctx, args[1:], stdin, stdout); err != nil {
			_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "kvo" {
		err := kvoAsAdmin(ctx, args[1:], stdin, stdout, stderr)
		var code exitCode
		switch {
		case errors.As(err, &code):
			return int(code)
		case err != nil:
			_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "admins" {
		if err := adminsCmd(ctx, args[1:], stdin, stdout); err != nil {
			_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "kms" {
		if err := kmsCmd(ctx, args[1:], stdin, stdout); err != nil {
			_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "backup" {
		if err := backupCmd(ctx, args[1:], stdin, stdout); err != nil {
			_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "worker" {
		if err := workerCmd(ctx, args[1:], stdin, stdout); errors.Is(err, ErrDryRun) {
			_, _ = fmt.Fprintln(stdout, "Dry run: nothing was changed.")
			return 0
		} else if err != nil {
			_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "system" {
		if err := systemCmd(ctx, args[1:], stdin, stdout); errors.Is(err, ErrDryRun) {
			_, _ = fmt.Fprintln(stdout, "Dry run: nothing was changed.")
			return 0
		} else if err != nil {
			_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "upgrade" {
		if err := upgradeCmd(ctx, args[1:], stdin, stdout); err != nil {
			_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "reset" {
		if err := resetCmd(ctx, args[1:], stdin, stdout); errors.Is(err, ErrDryRun) {
			_, _ = fmt.Fprintln(stdout, "Dry run: nothing was changed.")
			return 0
		} else if err != nil {
			_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "users" {
		if err := usersCmd(ctx, args[1:], stdin, stdout); err != nil {
			_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "restore" {
		if err := restoreCmd(ctx, args[1:], stdout); err != nil {
			_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
			return 1
		}
		return 0
	}
	if len(args) == 0 || args[0] != "init" {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	o, err := parseFolderInit(args[1:])
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
		return 2
	}
	run := initFolder
	if len(o.From) > 0 {
		run = rebuildFolder
	}
	if err := run(ctx, o, stdin, stdout); err != nil {
		_, _ = fmt.Fprintln(stderr, "kvoadm:", errText(err))
		return 1
	}
	return 0
}

// addressCommand reports whether a command is given a machine's address (or a host's name) and
// takes --cluster only to pick the cluster folder's keys and addresses.
// usage is what kvoadm prints when it's run with no command it knows.
const usage = `usage:
  kvoadm init [--ssh-key PATH] [--cluster NAME] [--cluster-dir PATH]   the cluster folder, with your SSH key in it; touches no machine
  kvoadm init --from [USER@]ADDRESS [--from …]… [--ssh-key PATH] [--name USER] [--yes]
                                                                   rebuild a lost folder from the machines: a new admin certificate (the old one
                                                                   revoked) and a new signing key. Control plane down: name every machine
  kvoadm system install --host HOST [--host HOST]… --kevasod PATH [--api-server URL] [--cluster-dns NAME] [--firewall=off] [--dry-run]
                                                                   the cluster's control plane: 1 host, or 3 or more (2 are refused)
  kvoadm system install --host HOST --kevasod PATH [--store sqlite|etcd] [--worker [--runtime NAME]… [--loop-storage SIZE | --storage-device /dev/DISK]] [--restore BACKUP (--no-hosts-added | --host-added NAME)] [--replace-unit]
                                                                   what one host alone also takes; what --worker's flags leave out is detected, as for worker install
  kvoadm system add --host HOST [--host HOST]… --kevasod PATH [--cluster-dns NAME] [--dry-run]
                                                                   more system nodes for the cluster (never from 1 voter to 2)
  kvoadm system add --host WORKER[,full|db-only][,api=URL] [--host …]…
                                                                   a host the cluster already has (a worker) becomes a system node too
      HOST is [NAME=][USER@]ADDRESS[:PORT][,full|db-only][,api=URL][,internal-ip=IP][,external-ip=IP][,host-key=SHA256:…][,region=R][,zone=Z]
        full (the default) is a control plane: the API, the controllers and a vote in the store. db-only is a vote in the store and nothing else.
        api=URL is where admins reach that host's API (it goes in kvoadm's and kvo's contexts); without it, the address the host reports.
        e.g. --host a=203.0.113.1 --host b=203.0.113.2 --host c=203.0.113.3,db-only
  kvoadm backup HOST|[USER@]ADDRESS --output FILE
  kvoadm host enable-worker HOST|[USER@]ADDRESS [--runtime NAME]… [--loop-storage SIZE | --storage-device /dev/DISK]
                                                                   a control plane that also runs silos; what the flags leave out is detected, as for worker install
  kvoadm host reconnect HOST|[USER@]ADDRESS [--server URL]
  kvoadm host trust-control-plane HOST|[USER@]ADDRESS [--data DIR] [--yes]
  kvoadm worker install --host [NAME=][USER@]ADDRESS[:PORT] --kevasod PATH [--runtime NAME]… [--storage-device /dev/DISK | --loop-storage SIZE]
                        [--region R] [--zone Z] [--label KEY=VALUE]… [--behind-nat] [--firewall=off] [--server URL] [--internal-ip IP] [--external-ip IP] [--host-key SHA256:…] [--dry-run]
                                                                   a machine that runs silos. It looks at the machine first and proposes the runtimes it can
                                                                   run and where silo disks go; in a terminal it asks for what the flags leave out, without
                                                                   one it never asks and takes what it proposes; it prints the full command that asks nothing
  kvoadm host pin-signing-key HOST|[USER@]ADDRESS                  put the folder's signing key on a host kvoadm init --from couldn't reach
  kvoadm host uninstall HOST control-plane | remove HOST | confirm-off NAME
  kvoadm host list | drain NAME | uncordon NAME
  kvoadm host sync                                                 refresh the folder's hosts (cluster.yaml) from the cluster; it only writes the file
  kvoadm host ssh NAME [list | add [USER@]ADDRESS[:PORT]… [--local] | remove ADDRESS…]
  kvoadm host addresses HOST add NAME ADDRESS --external|--internal | remove NAME | list   a host's extra addresses (an IP of type Host reserves one)
  kvoadm admins [list] | add NAME KEY.pub… | remove NAME | sync [--dry-run]
  kvoadm kvo [--cluster NAME] ARGS…   any kvo command, as the cluster's admin (kvo's own context is a plain user)
  kvoadm upgrade --kevasod PATH [--kevasod PATH…, one per OS and CPU] [--batch N] [--version V] [--dry-run]
  kvoadm users invite NAME [-n NS --role role/NAME|clusterrole/NAME | --cluster-role NAME] [--group G]… | list | disable NAME | resign HOST|[USER@]ADDRESS --name USER [--revoke-older]
  kvoadm kms rotate HOST|[USER@]ADDRESS [--new-recovery-key]
  kvoadm reset HOST|[USER@]ADDRESS [--host-key SHA256:…] [--dry-run] [--yes] [--force] [--wipe-storage]
  kvoadm restore status [--cluster NAME]

Every command that logs in to a machine takes --ssh-key PATH, --ssh-port N, --host-key SHA256:…
and --ssh-wait D: how long to keep trying a machine whose SSH isn't answering yet (refused, reset,
or dropped mid-handshake, as a fresh machine restarting sshd does; default 60s, 0 tries once). It
says "waiting for SSH on HOST (ADDRESS): why" meanwhile; a refused login or an untrusted host key
is never tried again.

Start with kvoadm init: it makes the cluster's folder and records your SSH key there, so no later
command needs --ssh-key (the flag stays, to use another key once). The folder holds two files:
cluster.yaml, the team's, to commit (the API and CA, the admins and their public keys, and every
host with its role, its SSH addresses in the order to try and its host key; never a secret), and
local.yaml, this machine's alone, kept out of git (who you are, your SSH key's path, your admin
credential, addresses only you use). kvo keeps ~/.kevaso/config.yaml.

Another program on this machine can hold a cluster's admin sign-in instead (ADR 0016): a file of
its own in ~/.kevaso/clusters.d/ names the cluster and the program's socket. kvoadm then talks to the
control plane through it, with no credential of its own, and refuses every command that logs in to a
machine over SSH.

system install and system add check the shape first, then look at every machine (a ✗ on any stops
everything, nothing changed), install the first host, join the others to the store as learners,
which have no vote, and only then promote them one after the other. Run the same command again
after a failure: it goes on from what's done, and never installs a finished host twice.

worker install proposes from what the machine has: a Mac runs tart and nothing else; Linux with
/dev/kvm gets cloud-hypervisor (openshell, docker, podman and openshell-container are there to
choose); Linux without it gets docker and podman. A runtime the machine can't run is listed with
why, never proposed, and refused when asked for. Silo disks (only microVM runtimes need them set
up) go in a file at /var/lib/kevaso-storage.img; an empty disk is found and named, and taken only
with --storage-device or a yes in the terminal. Runtimes: --runtime NAME, once each (none: no
runtime yet); storage: --storage-device or --loop-storage; the name: NAME= in --host.

Which folder a command acts on, in this order:
  1. --cluster-dir PATH
  2. $KVOADM_CLUSTER_DIR
  3. a cluster.yaml in the current directory or a parent, as git finds .git (keep the folder in a repo)
  4. ~/.kevaso/clusters/NAME ($KVOADM_HOME replaces ~/.kevaso): --cluster NAME, else $KVOADM_CLUSTER, else the only one
The step-by-step guide: https://dlebee.github.io/kevaso-docs/setup/prepare/`

func addressCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "backup", "kms", "reset", "check", "system":
		return true
	case "host":
		return len(args) > 1 && (args[1] == "trust-control-plane" || args[1] == "enable-worker" || args[1] == "pin-signing-key")
	}
	return false
}

// InitOptions are the flags of a command that sets a machine up (kvoadm system install, worker install)
// or logs in to one.
type InitOptions struct {
	User, Address, Name, SSHKey, HostKey, Kevasod, APIServer, Cluster, UserName string
	SSHPort                                                                     int
	HostKeyFirstUse                                                             bool   // trust the host key without asking (tests only)
	Worker                                                                      bool   // also install the worker component (one-host cluster)
	LoopStorage                                                                 string // development: back silo disks with a loop file of this size
	StorageDevice                                                               string // a whole, empty disk for the silos' volume group
	// InternalIP and ExternalIP are the machine's addresses as the operator declares them (design
	// §7.0): its address on its own network, and the one reachable from outside it. Neither
	// given: the SSH address, as its internal IP (kvoadm can't know it's reachable from outside).
	InternalIP, ExternalIP string
	EgressExtraCA          string   // a PEM file on the host the egress gate also trusts upstream
	Runtimes               []string // worker runtimes (default cloud-hypervisor)
	GatewayScope           string   // OpenShell: host | namespace | silo
	Password               bool     // log in with a password once (no --ssh-key): kvoadm then adds its own key
	// SSHWait is --ssh-wait: how long to keep trying a machine whose SSH isn't answering yet
	// (refused, reset, dropped mid-handshake: a fresh machine restarting sshd). nil:
	// sshboot.DefaultWait; 0: one attempt. Derived options carry it (copy the field).
	SSHWait *time.Duration
	// Extra hardening, only when asked for (flags, or a question in a terminal).
	DisablePasswordLogin bool
	ChangeRootPassword   bool
	DryRun               bool     // look at the machine, change nothing
	Restore              string   // a backup to restore (kvoadm backup), instead of a new cluster
	NoHostsAdded         bool     // restore: no host joined since the backup
	HostsAdded           []string // restore: a host that joined since the backup (repeatable)
	Store                string   // system install: sqlite (default) or etcd (the embedded member with a peer listener, ready for more system nodes)
	ReplaceUnit          bool     // write kevasod.service from this run's flags only
	// Firewall is --firewall=on|off: the Host's spec.firewall (Kevaso's host firewall, ADR 0015).
	// "": not said (a new host's is on; an existing host's stays as the cluster has it).
	Firewall       string
	keys           string // the cluster folder holding kvoadm's signing and SSH keys (admconfig)
	direct         bool   // dial this address as given (dialHostAt already picked it)
	sshRefused     error  // why no machine is logged in to (a proxied admin: prepareTarget)
	nameGiven      bool
	internalGiven  bool // --internal-ip was on the command line
	externalGiven  bool // --external-ip was on the command line
	etcdPeerGiven  bool
	joinGiven      bool
	EtcdPeerListen string // kept from an installed unit unless this run sets it
	Join           string // a joined system node's --join, kept the same way
	JoinTokenFile  string
	CAFile         string
	storeGiven     bool // --store was on the command line (sqlite and omitting it are otherwise the same)
	clusterGiven   bool
	userGiven      bool // --user was on the command line
	looked         bool // the machine was already looked at (worker install)
	hardeningAsked bool // a hardening flag was given: don't ask
}

// parseInitNoCredential reads the flags of a command that sets a machine up. The login isn't
// checked here: the SSH key may come from the cluster folder, read later.
func parseInitNoCredential(args []string) (InitOptions, error) {
	var rest []string
	store := ""
	var replace, storeGiven bool
	var noHosts bool
	var added []string
	firewall := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--replace-unit":
			replace = true
			continue
		case "--store":
			if i+1 >= len(args) {
				return InitOptions{}, errors.New("--store needs a value: sqlite or etcd")
			}
			store, storeGiven = args[i+1], true
			i++
		case "--no-hosts-added":
			noHosts = true
		case "--host-added":
			if i+1 >= len(args) {
				return InitOptions{}, errors.New("--host-added needs a host name")
			}
			i++
			added = append(added, args[i])
		case "--firewall":
			if i+1 >= len(args) {
				return InitOptions{}, errors.New("--firewall needs a value: --firewall=off or --firewall=on")
			}
			i++
			firewall = args[i]
		default:
			if v, ok := strings.CutPrefix(args[i], "--firewall="); ok {
				firewall = v
				continue
			}
			rest = append(rest, args[i])
		}
	}
	if firewall != "" && firewall != v1.FirewallOn && firewall != v1.FirewallOff {
		return InitOptions{}, fmt.Errorf("--firewall=%s: want --firewall=off (Kevaso's host firewall off for this host) or --firewall=on", firewall)
	}
	o, err := parseTarget(rest)
	if err != nil {
		return o, err
	}
	o.Firewall = firewall
	o.ReplaceUnit, o.storeGiven = replace, storeGiven
	o.NoHostsAdded, o.HostsAdded = noHosts, added
	if o.Restore != "" && !o.NoHostsAdded && len(o.HostsAdded) == 0 { // a restore names the hosts the backup cannot know
		return o, errors.New("kvoadm system install --restore needs --no-hosts-added, or --host-added NAME for each host joined since the backup")
	}
	if o.NoHostsAdded && len(o.HostsAdded) > 0 { // one statement, not both
		return o, errors.New("kvoadm system install --restore takes --no-hosts-added or --host-added, not both")
	}
	if o.Restore == "" && (o.NoHostsAdded || len(o.HostsAdded) > 0) {
		return o, errors.New("--no-hosts-added and --host-added are only for kvoadm system install --restore")
	}
	switch store {
	case "", "sqlite":
	case "etcd":
		o.Store = "etcd"
	default:
		return o, fmt.Errorf("--store %s: want sqlite or etcd", store)
	}
	if o.Kevasod == "" {
		return o, errors.New("--kevasod PATH is required: a kevasod binary for the host's OS and CPU (release downloads come later)")
	}
	if err := needIPs(o); err != nil {
		return o, err
	}
	return o, nil
}

// parseTarget reads the target and the flags every command that logs in to a machine shares.
func parseTarget(args []string) (InitOptions, error) {
	o := InitOptions{SSHPort: 22, Cluster: "kevaso"}
	var target string
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", a)
			}
			i++
			return args[i], nil
		}
		var err error
		if handled, err := sshFlag(&o, a, next); handled {
			if err != nil {
				return o, err
			}
			continue
		}
		switch a {
		case "--name":
			o.Name, err = next()
			o.nameGiven = true
		case "--kevasod":
			o.Kevasod, err = next()
		case "--api-server":
			o.APIServer, err = next()
		case "--cluster":
			o.Cluster, err = next()
			o.clusterGiven = true
		case "--restore":
			o.Restore, err = next()
		case "--user":
			o.UserName, err = next()
			o.userGiven = true
		case "--password":
			o.Password = true
		case "--disable-password-login":
			o.DisablePasswordLogin, o.hardeningAsked = true, true
		case "--change-root-password":
			o.ChangeRootPassword, o.hardeningAsked = true, true
		case "--dry-run":
			o.DryRun = true
		case "--no-extra-hardening":
			o.hardeningAsked = true
		case "--accept-host-key-on-first-use":
			o.HostKeyFirstUse = true
		case "--worker":
			o.Worker = true
		case "--loop-storage":
			o.LoopStorage, err = next()
		case "--storage-device":
			o.StorageDevice, err = next()
		case "--internal-ip":
			o.InternalIP, err = next()
			o.internalGiven = true
		case "--external-ip":
			o.ExternalIP, err = next()
			o.externalGiven = true
		case "--egress-extra-ca":
			o.EgressExtraCA, err = next()
		case "--runtime":
			var v string
			v, err = next()
			o.Runtimes = append(o.Runtimes, v)
		case "--openshell-gateway-scope":
			o.GatewayScope, err = next()
		default:
			if strings.HasPrefix(a, "-") {
				return o, fmt.Errorf("unknown flag %s", a)
			}
			if target != "" {
				return o, fmt.Errorf("one target only (got %q and %q)", target, a)
			}
			target = a
		}
		if err != nil {
			return o, err
		}
	}
	if target == "" {
		return o, errors.New("which machine? give [USER@]ADDRESS")
	}
	if o.LoopStorage != "" && o.StorageDevice != "" {
		return o, errors.New("--loop-storage or --storage-device, not both")
	}
	if o.StorageDevice != "" && !strings.HasPrefix(o.StorageDevice, "/dev/") {
		return o, fmt.Errorf("--storage-device %s: give the disk's /dev path (it must be whole and empty)", o.StorageDevice)
	}
	o.User, o.Address = splitTarget(target)
	if o.Name == "" {
		o.Name = strings.ReplaceAll(o.Address, ".", "-")
	}
	for _, f := range []struct{ flag, v string }{{"--internal-ip", o.InternalIP}, {"--external-ip", o.ExternalIP}} {
		if a, err := netip.ParseAddr(f.v); f.v != "" && (err != nil || !a.Is4()) {
			if err == nil && a.Is6() && !a.Is4In6() {
				return o, fmt.Errorf("%s %q: want an IPv4 address (the mesh is IPv4); a global IPv6 address is the host's spec.externalIPv6, set once it has joined", f.flag, f.v)
			}
			return o, fmt.Errorf("%s %q: want an IPv4 address", f.flag, f.v)
		}
	}
	if o.InternalIP == "" && o.ExternalIP == "" {
		if a, err := netip.ParseAddr(o.Address); err == nil && a.Is4() {
			o.InternalIP = o.Address
		}
	}
	if o.UserName == "" {
		if u, err := user.Current(); err == nil {
			o.UserName = strings.ToLower(u.Username)
		}
	}
	return o, nil
}

// splitTarget reads [USER@]ADDRESS: the login (root when none is given) and the address. A
// login other than root runs every command through sudo (dialHost).
func splitTarget(target string) (user, address string) {
	if u, a, ok := strings.Cut(target, "@"); ok && u != "" {
		return u, a
	}
	return "root", strings.TrimPrefix(target, "@")
}

// askHardening returns the extra hardening steps: from the flags, or, in a terminal with none of
// them given, from a question for each (No by default). Scripts never get a question.
func askHardening(o InitOptions, stdin io.Reader, out io.Writer) (sshboot.HardenOptions, error) {
	h := sshboot.HardenOptions{DisablePasswordLogin: o.DisablePasswordLogin, ChangeRootPassword: o.ChangeRootPassword}
	f, ok := stdin.(*os.File)
	if o.hardeningAsked || !ok || !term.IsTerminal(int(f.Fd())) {
		return h, nil
	}
	form := huh.NewForm(huh.NewGroup(
		huh.NewConfirm().
			Title("Turn off SSH password logins on this machine?").
			Description("Keys only from then on: nobody can guess their way in. Check that your key works first.").
			Affirmative("Turn off").Negative("Leave as is").
			Value(&h.DisablePasswordLogin),
		huh.NewConfirm().
			Title("Change root's password to a random one?").
			Description("Nobody will know it, you included: you'd log in with keys, or reset it from your provider's console.").
			Affirmative("Change it").Negative("Leave as is").
			Value(&h.ChangeRootPassword),
	)).WithInput(f).WithOutput(out)
	if err := form.Run(); err != nil {
		return h, err
	}
	return h, nil
}

// needCredential: kvoadm logs in with the SSH key the cluster folder records (or --ssh-key), or,
// only if you say so, with a password once (https://dlebee.github.io/kevaso-docs/setup/prepare/
// explains both).
func needCredential(o InitOptions) error {
	if o.sshRefused != nil {
		return o.sshRefused
	}
	if o.SSHKey == "" && !o.Password {
		return fmt.Errorf("%w (or --password to type the machine's password once: kvoadm then adds its own key)", errNoSSHKey())
	}
	if o.SSHKey != "" && o.Password {
		return errors.New("--ssh-key or --password, not both")
	}
	return nil
}

// ElfArch maps a Linux binary's machine type to `uname -m` names.
func ElfArch(path string) (string, error) {
	f, err := elf.Open(path)
	if err != nil {
		return "", fmt.Errorf("%s: not a Linux binary: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	switch f.Machine {
	case elf.EM_X86_64:
		return "x86_64", nil
	case elf.EM_AARCH64:
		return "aarch64", nil
	}
	return "", fmt.Errorf("%s: unsupported machine %v", path, f.Machine)
}

// SigningKey loads (or creates) the ed25519 key kvoadm signs binaries with, and its public key as
// PEM for the host to pin. Release binaries will be signed by the project's key instead.
func SigningKey(dir string) (ed25519.PrivateKey, []byte, error) {
	path := filepath.Join(dir, "signing.key")
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, nil, fmt.Errorf("%s: not PEM", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, nil, err
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, nil, fmt.Errorf("%s: not an ed25519 key", path)
		}
		return priv, pubPEM(priv), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, nil, err
	}
	return priv, pubPEM(priv), nil
}

func pubPEM(priv ed25519.PrivateKey) []byte {
	der, _ := x509.MarshalPKIXPublicKey(priv.Public())
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// SSHKey loads (or creates) kvoadm's own SSH key, which it installs on hosts it sets up.
func SSHKey(dir string) (ssh.Signer, []byte, error) {
	path := filepath.Join(dir, "id_ed25519")
	if b, err := os.ReadFile(path); err == nil {
		s, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, nil, err
		}
		return s, ssh.MarshalAuthorizedKey(s.PublicKey()), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	blk, err := ssh.MarshalPrivateKey(priv, "kvoadm")
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(blk), 0o600); err != nil {
		return nil, nil, err
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return s, ssh.MarshalAuthorizedKey(s.PublicKey()), nil
}

// Reach is where other hosts reach this machine: its external IP if it has one, else its internal
// IP, else the SSH address (ADR 0010).
func (o InitOptions) Reach() string {
	switch {
	case o.ExternalIP != "":
		return o.ExternalIP
	case o.InternalIP != "":
		return o.InternalIP
	}
	return o.Address
}

// ipArgs are kevasod's flags for the machine's addresses.
func (o InitOptions) ipArgs() []string {
	var args []string
	if o.InternalIP != "" {
		args = append(args, "--internal-ip", o.InternalIP)
	}
	if o.ExternalIP != "" {
		args = append(args, "--external-ip", o.ExternalIP)
	}
	return args
}

// needIPs says the machine needs an address of its own when neither flag gave one and the SSH
// target is a name.
func needIPs(o InitOptions) error {
	if o.InternalIP == "" && o.ExternalIP == "" {
		return fmt.Errorf("%s isn't an IPv4 address: say which addresses the machine has, --internal-ip IP (on its own network) and/or --external-ip IP (reachable from outside it)", o.Address)
	}
	return nil
}

// etcdPeers is where the unit says the member listens and where other members dial it.
// The flag is the internal address. The member also binds the reach address when that
// address is on one of its own interfaces (etcd.Start); under 1:1 NAT it is not, and the
// internal listener is what answers. Other members dial the reach address.
func etcdPeers(o InitOptions) (listen, advertise string) {
	if o.EtcdPeerListen != "" {
		listen = o.EtcdPeerListen
	} else {
		host := o.Reach()
		if o.InternalIP != "" {
			host = o.InternalIP
		}
		listen = net.JoinHostPort(host, etcd.DefaultPeerPort)
	}
	advertise = listen
	if o.Reach() != "" {
		advertise = net.JoinHostPort(o.Reach(), etcd.DefaultPeerPort)
	}
	return listen, advertise
}

// etcdPeerFlags are kevasod's store flags for o.
func etcdPeerFlags(o InitOptions) []string {
	listen, advertise := etcdPeers(o)
	args := []string{"--store", "etcd", "--etcd-peer-listen", listen}
	if advertise != listen {
		args = append(args, "--etcd-advertise-peer", advertise)
	}
	return args
}

// Unit is the control plane's systemd unit.
func Unit(o InitOptions) string {
	args := append(append([]string{"control-plane", "--name", o.Name}, o.ipArgs()...), "--cluster", o.Cluster)
	if o.Address != o.InternalIP && o.Address != o.ExternalIP {
		args = append(args, "--extra-name", o.Address)
	}
	if o.Store == "etcd" {
		args = append(args, etcdPeerFlags(o)...)
	}
	if o.Join != "" {
		args = append(args, "--join", o.Join)
		if o.JoinTokenFile != "" {
			args = append(args, "--join-token-file", o.JoinTokenFile)
		}
		if o.CAFile != "" {
			args = append(args, "--ca-file", o.CAFile)
		}
	}
	if o.Worker {
		args = append(args, workerArgs(o)...)
	}
	return `[Unit]
Description=Kevaso control plane (kevasod)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/kevasod ` + strings.Join(args, " ") + `
Restart=always
RestartPreventExitStatus=` + strconv.Itoa(exitRefused) + `
RestartSec=2
RuntimeDirectory=kevaso
RuntimeDirectoryMode=0700
StateDirectory=kevaso
StateDirectoryMode=0700

[Install]
WantedBy=multi-user.target
`
}

func readLine(r *bufio.Reader) (string, error) {
	s, err := r.ReadString('\n')
	if err != nil && s == "" {
		return "", err
	}
	return strings.TrimRight(s, "\r\n"), nil
}

// installFirst sets up the first machine of the folder's cluster as its control plane: the
// cluster made on it, your admin credential and kvo context, the recovery key (shown once). o's
// cluster, user and SSH key are the folder's already (systemInstall).
func installFirst(ctx context.Context, kc *admconfig.Config, o InitOptions, stdin io.Reader, out io.Writer) error {
	say := func(f string, a ...any) { _, _ = fmt.Fprintf(out, "→ "+f+"\n", a...) }
	root, err := admconfig.Root()
	if err != nil {
		return err
	}
	var restore []byte
	existing := false    // the machine already holds this cluster's data (a volume moved over to it)
	if o.Restore != "" { // first: a restore says which cluster the backup is of
		var err error
		if restore, err = prepareRestore(&o, stdin, out); err != nil {
			return fmt.Errorf("restore: %w", err)
		}
		if o.Cluster != kc.Cluster() {
			return fmt.Errorf("restore: the backup is of cluster %q, and %s is cluster %q's folder: make the backup's folder first (kvoadm init --cluster %s), then run this again with --cluster %s",
				o.Cluster, kc.Folder(), kc.Cluster(), o.Cluster, o.Cluster)
		}
	}
	o.keys = kc.Folder()
	home := kc.Folder()
	conn, err := bootstrap(ctx, o, home, stdin, out, say)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if restore != nil {
		if _, err := conn.Run(ctx, "kevasod admin restore --data /var/lib/kevaso", restore); err != nil {
			return fmt.Errorf("restore: %w", err)
		}
		say("backup restored into /var/lib/kevaso: store, cluster CA, and the master key rebuilt with the recovery key")
	} else {
		// Starting a cluster is always explicit (§0.7): the record that makes the next start create
		// it. kevasod's unit never creates one, so a node that loses its data refuses to start.
		rec, err := conn.Run(ctx, "kevasod admin create-cluster --cluster "+sshboot.Quote(o.Cluster)+" --data /var/lib/kevaso", nil)
		if err != nil {
			return fmt.Errorf("create cluster %s: %w", o.Cluster, err)
		}
		if existing = clusterExists(rec); existing {
			say("cluster %s found on this host (its data in /var/lib/kevaso): starting it as it is, no new cluster", o.Cluster)
		} else {
			say("cluster %s created on this host (its record in /var/lib/kevaso)", o.Cluster)
		}
	}
	text, err := readInstalledUnit(ctx, conn)
	if err != nil {
		return err
	}
	if text == "" && restore != nil && !o.ReplaceUnit {
		next, err := o.withRestoredHost(restore)
		if err != nil {
			return fmt.Errorf("restore: %w", err)
		}
		o = next
	}
	o, unit, err := MergeUnit(text, o)
	if err != nil {
		return err
	}
	if err := installUnits(ctx, conn, UnitsFor(unit, o.Worker, o.Runtimes)); err != nil {
		return err
	}
	say("control plane started (kevasod.service)")
	if o.Worker {
		say("fence installed (%s): it acts once other system nodes could start this host's silos", FenceUnitName)
	}

	// 5. Your credentials: the key is made here, only the CSR goes to the host.
	keyPEM, certPEM, caPEM, err := signUserOverSSH(ctx, conn, o.UserName)
	if err != nil {
		return err
	}
	cred := struct{ Certificate, CA string }{Certificate: string(certPEM), CA: string(caPEM)}
	server := o.APIServer
	if server == "" {
		server = "https://" + net.JoinHostPort(o.Address, "6443")
	}
	kc.Shared.Cluster, kc.Shared.Server = o.Cluster, server
	if err := keepAPIServer(ctx, conn, server); err != nil {
		return err
	}
	kc.Local.Admin = o.UserName
	if kc.Local.SSHKey == "" && o.SSHKey != "" {
		if abs, err := filepath.Abs(o.SSHKey); err == nil {
			kc.Local.SSHKey = abs
		}
	}
	// You are the cluster's first admin: your public key goes in the shared file, for kvoadm
	// admins sync to put on every host.
	if pub := publicKeyOf(kc.Local.SSHKey); pub != "" && !adminListed(kc, o.UserName) {
		_ = kc.SetAdmin(o.UserName, pub)
	}
	if err := kc.WriteCredentials([]byte(cred.CA), []byte(cred.Certificate), keyPEM); err != nil {
		return err
	}
	if err := kc.Save(); err != nil {
		return err
	}
	say("cluster %s: kvoadm's config and admin credential in %s (server %s)", o.Cluster, kc.Folder(), server)
	if cert, err := pki.ParseCertificatePEM([]byte(cred.Certificate)); err == nil {
		say("the admin certificate for %s is valid until %s. After that, run: kvoadm users resign %s --name %s",
			o.UserName, cert.NotAfter.UTC().Format("2006-01-02"), o.Name, o.UserName)
	}

	// 6. Check it from here, over TLS, the way kvoadm will.
	c, err := client.NewTLS(server, []byte(cred.CA), []byte(cred.Certificate), keyPEM)
	if err != nil {
		return err
	}
	if err := waitHostReady(ctx, c, o.Name, 2*time.Minute); err != nil {
		return err
	}
	if err := setFirewall(ctx, c, o.Name, o.Firewall, say); err != nil {
		return err
	}
	say("host %s is Ready. Try: kvoadm host list", o.Name)

	// 6b. Your kvo: a plain user (editor in every namespace, nothing cluster-wide), never the admin
	// certificate, which stays in the cluster folder (kvoadm kvo … runs kvo as the admin).
	cfgPath := filepath.Join(root, "config.yaml")
	if p := os.Getenv("KVO_CONFIG"); p != "" && !inClusterFolders(root, p) && !inFolder(kc.Folder(), p) { // never a cluster folder's admin file
		cfgPath = p
	}
	if err := kvoUser(ctx, c, conn, o.UserName, o.Cluster, server, o.Name, []byte(cred.CA), cfgPath, say); err != nil {
		return fmt.Errorf("kvo's user: %w", err)
	}
	if p, err := adminKvoConfig(kc); err == nil {
		say("kvo as the admin: kvoadm kvo ARGS… (or KVO_CONFIG=%s kvo ARGS…)", p)
	}
	// How kvoadm reaches it (kvoadm upgrade, system add), as for every host it sets up, and
	// its line in the folder's inventory.
	target := fmt.Sprintf("%s@%s", o.User, net.JoinHostPort(o.Address, strconv.Itoa(o.SSHPort)))
	_ = annotateSSH(ctx, c, o.Name, target, conn.Fingerprint)
	recordHost(kc, o.Name, admconfig.RoleFull, o.Worker, target, conn.Fingerprint, say)
	syncAdminsTo(ctx, kc, conn, o, say)

	// 7. The recovery key for secrets: made on the host, shown once, here, and never again.
	rk, err := conn.Run(ctx, "kevasod admin recovery-key", nil)
	switch {
	case err == nil:
		var r client.RecoveryKey
		if json.Unmarshal(lastLine(rk), &r) == nil && r.RecoveryKey != "" {
			_, _ = fmt.Fprintf(out, "\nRecovery key for secrets (the spare key to them; shown only now, keep it offline):\n\n    %s\n\n", r.RecoveryKey)
		}
	case !strings.Contains(err.Error(), "AlreadyExists"):
		return fmt.Errorf("recovery key: %w", err)
	case restore != nil:
		say("the recovery key is still the one you restored with")
	case existing:
		say("the recovery key is still this cluster's: no new one is made")
	}
	// 8. After a restore, or on a machine that took over the cluster's data: the workers, pointed
	// at this control plane (its address may be new).
	if restore != nil || existing {
		if err := reconnectWorkers(ctx, o, kc, c, "https://"+net.JoinHostPort(o.Reach(), "6443"), stdin, out); err != nil {
			return fmt.Errorf("reconnecting workers: %w", err)
		}
	}
	if restore != nil {
		if err := printRestoreAccount(ctx, c, out); err != nil {
			return fmt.Errorf("restore: %w", err)
		}
	}
	return nil
}

// bootstrap is what every host gets from kvoadm, over one SSH session (design §3.1): the host key
// checked, the machine checked, keys instead of the password (rotated), and a signed kevasod
// verified on the host. It returns the connection, for installing a component.
func bootstrap(ctx context.Context, o InitOptions, home string, stdin io.Reader, out io.Writer, say func(string, ...any)) (*sshboot.Conn, error) {
	in := bufio.NewReader(stdin)

	binOS, binArch, err := BinaryTarget(o.Kevasod)
	if err != nil {
		return nil, err
	}
	bin, err := os.ReadFile(o.Kevasod)
	if err != nil {
		return nil, err
	}
	signKey, signPub, err := SigningKey(home)
	if err != nil {
		return nil, err
	}
	_, ownPub, err := SSHKey(filepath.Join(home, "ssh"))
	if err != nil {
		return nil, err
	}

	// 1. Connect: host key first, then a key or the password (asked once).
	conn, usedPassword, err := dialHost(ctx, o, in, stdin, out)
	if err != nil {
		return nil, err
	}
	say("connected to %s (host key %s)", net.JoinHostPort(o.Address, strconv.Itoa(o.SSHPort)), conn.Fingerprint)

	// Look before changing anything (--dry-run stops here), unless the caller already did.
	if o.looked {
		// worker install looked before declaring the Host
	} else if _, fit, err := inspectMachine(ctx, conn, o, out); err != nil {
		_ = conn.Close()
		return nil, err
	} else if !fit {
		_ = conn.Close()
		return nil, errors.New("fix the ✗ lines first: nothing was changed")
	}
	if o.DryRun {
		_ = conn.Close()
		return nil, ErrDryRun
	}

	// 2. Check the machine.
	uname, err := conn.Run(ctx, "uname -m", nil)
	if err != nil {
		return nil, err
	}
	if got := strings.TrimSpace(string(uname)); got != binArch {
		return nil, fmt.Errorf("the host is %s but --kevasod is built for %s", got, binArch)
	}
	hostOS, err := conn.OS(ctx)
	if err != nil {
		return nil, err
	}
	if hostOS != binOS {
		return nil, fmt.Errorf("the host runs %s but --kevasod is built for %s", hostOS, binOS)
	}
	if hostOS == "darwin" {
		if o.Password || o.DisablePasswordLogin || o.ChangeRootPassword {
			return nil, errors.New("on a Mac kvoadm logs in with an SSH key and changes nothing about SSH: no --password, --disable-password-login or --change-root-password")
		}
	} else if _, err := conn.Run(ctx, "command -v openssl >/dev/null && command -v systemctl >/dev/null", nil); err != nil {
		return nil, errors.New("the host needs openssl and systemd")
	}

	// 3. If a password got us in, add kvoadm's own key, so later commands don't need it.
	if usedPassword {
		if err := conn.AuthorizeKey(ctx, ownPub); err != nil {
			return nil, err
		}
		say("added kvoadm's SSH key (%s) to root's authorized_keys; kvoadm logs in with it when the folder records no key of yours", filepath.Join(home, "ssh", "id_ed25519"))
	}
	if hostOS == "darwin" {
		say("a Mac: no SSH hardening, and no install record: kvoadm reset removes Kevaso's own files, never Tart, its images or SSH")
	} else {
		// Extra hardening: only what you ask for.
		h, err := askHardening(o, stdin, out)
		if err != nil {
			return nil, err
		}
		if err := conn.Harden(ctx, h); err != nil {
			return nil, err
		}
		if h.DisablePasswordLogin {
			say("SSH password logins are off: keys only from now on")
		}
		if h.ChangeRootPassword {
			say("root's password changed to a random one nobody knows (log in with keys, or reset it from the provider's console)")
		}

		// 4. Record the host as it is, before anything of Kevaso's lands, so kvoadm reset undoes
		// exactly what this install adds.
		if err := recordInstall(ctx, conn, say); err != nil {
			return nil, err
		}
	}

	// 5. Install kevasod, signature checked on the host, and start the control plane.
	if err := conn.PinSigningKey(ctx, signPub); err != nil {
		return nil, err
	}
	conn.Progress = UploadProgress(say)
	if err := conn.InstallBinary(ctx, "kevasod", bin, ed25519.Sign(signKey, bin)); err != nil {
		return nil, err
	}
	say("kevasod installed (signature verified on the host)")
	return conn, nil
}

// clusterExists reads what `kevasod admin create-cluster` answers (the record, as JSON, on its last
// line): true when the record is of a cluster that was already started here, so init found the
// cluster's data on the machine (a data volume moved to it) rather than making a new one.
func clusterExists(out []byte) bool {
	var r struct {
		State string `json:"state"`
	}
	if len(bytes.TrimSpace(out)) == 0 || json.Unmarshal(lastLine(out), &r) != nil {
		return false
	}
	return r.State != "" && r.State != "new"
}

// runner is a host kvoadm has logged in to.
type runner interface {
	Run(ctx context.Context, cmd string, stdin []byte) ([]byte, error)
}

// signUserOverSSH makes a key here and has the control plane sign a certificate for userName.
// Only the request crosses SSH. The signed certificate is for that user.
func signUserOverSSH(ctx context.Context, run runner, userName string) (keyPEM, certPEM, caPEM []byte, err error) {
	return signUserOverSSHAs(ctx, run, userName, "")
}

// signUserOverSSHAs signs a user certificate for a role ("" is cluster-admin; userRole has no
// power of its own, only what RBAC binds to the name).
func signUserOverSSHAs(ctx context.Context, run runner, userName, role string) (keyPEM, certPEM, caPEM []byte, err error) {
	return signUserOverSSHWith(ctx, run, userName, role, "")
}

// signUserOverSSHOpts is signUserOverSSHAs that, with replace, revokes every older certificate
// of that name and role.
func signUserOverSSHOpts(ctx context.Context, run runner, userName, role string, replace bool) (keyPEM, certPEM, caPEM []byte, err error) {
	if !replace {
		return signUserOverSSHAs(ctx, run, userName, role)
	}
	return signUserOverSSHWith(ctx, run, userName, role, " --replace")
}

// signUserOverSSHWith is signUserOverSSHAs with more of sign-user's flags (" --replace").
func signUserOverSSHWith(ctx context.Context, run runner, userName, role, flags string) (keyPEM, certPEM, caPEM []byte, err error) {
	keyPEM, csrPEM, err := client.NewKeyAndCSR(userName)
	if err != nil {
		return nil, nil, nil, err
	}
	cmd := "kevasod admin sign-user --name " + sshboot.Quote(userName) + flags
	if role != "" {
		cmd += " --role " + sshboot.Quote(role)
	}
	resp, err := run.Run(ctx, cmd, csrPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	var cred struct{ Certificate, CA string }
	if err := json.Unmarshal(lastLine(resp), &cred); err != nil {
		return nil, nil, nil, fmt.Errorf("sign-user answer: %w", err)
	}
	id, err := pki.IdentityOfPEM([]byte(cred.Certificate))
	if err != nil {
		return nil, nil, nil, err
	}
	if id.Type != "user" || id.Name != userName {
		return nil, nil, nil, fmt.Errorf("the signed certificate is for %s %s, not user %s", id.Type, id.Name, userName)
	}
	return keyPEM, []byte(cred.Certificate), []byte(cred.CA), nil
}

func lastLine(b []byte) []byte {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return []byte(lines[len(lines)-1])
}

func waitHostReady(ctx context.Context, c *client.Client, name string, d time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	var last error
	for {
		var h v1.Host
		err := c.Get(ctx, "Host", "", name, &h)
		if err == nil && meta.IsTrue(h.Status.Conditions, "Ready") {
			return nil
		}
		if err != nil {
			last = err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("host %s not Ready in %v (last error: %v)", name, d, last)
		case <-time.After(time.Second):
		}
	}
}

// dialHost connects to a host the way kvoadm does: the host key pinned or confirmed first, then a
// key or the password (asked once).
func dialHost(ctx context.Context, o InitOptions, in *bufio.Reader, stdin io.Reader, out io.Writer) (*sshboot.Conn, bool, error) {
	conn, _, usedPassword, err := dialHostUsed(ctx, o, in, stdin, out)
	return conn, usedPassword, err
}

// dialHostUsed is dialHost that also returns the options it connected with: for a host's name,
// the user, address and port of the address that answered (o has only the name, and user root).
func dialHostUsed(ctx context.Context, o InitOptions, in *bufio.Reader, stdin io.Reader, out io.Writer) (*sshboot.Conn, InitOptions, bool, error) {
	kc := targetCluster(ctx)
	if kc != nil && kc.Proxied() { // the program that holds the admin sign-in holds the SSH key too
		return nil, o, false, kc.ErrSSHProxied()
	}
	if !o.direct {
		// The cluster folder knows this target: a host's name tries the host's addresses in order;
		// one of its addresses gets the host key pinned for it.
		prepareTarget(kc, &o)
		if kc != nil {
			if kc.HasHost(o.Address) && o.SSHPort == 22 {
				h := &v1.Host{ObjectMeta: meta.ObjectMeta{Name: o.Address}}
				if c, err := kc.Client(); err == nil { // the cluster's record: the host key pinned for it
					var got v1.Host
					if c.Get(ctx, "Host", "", o.Address, &got) == nil {
						h = &got
					}
				}
				conn, used, err := dialHostAt(ctx, kc, h, o, stdin, out)
				return conn, used, false, err
			}
			if name, ok := kc.HostFor(net.JoinHostPort(o.Address, strconv.Itoa(o.SSHPort))); ok && o.HostKey == "" {
				o.HostKey = kc.HostKey(name)
			}
		}
	}
	policy := sshboot.HostKeyPolicy{Pin: o.HostKey}
	if o.HostKey == "" {
		policy.Confirm = func(typ, fp string) bool {
			if o.HostKeyFirstUse {
				return true
			}
			_, _ = fmt.Fprintf(out, "host key of %s is %s %s. Trust it? Type yes: ", o.Address, typ, fp)
			line, _ := readLine(in)
			return strings.TrimSpace(line) == "yes"
		}
	}
	var auth sshboot.Auth
	usedPassword := false
	if o.SSHKey == "" && !o.Password {
		return nil, o, false, errNoSSHKey()
	}
	if o.SSHKey != "" {
		b, err := os.ReadFile(o.SSHKey)
		if err != nil {
			return nil, o, false, err
		}
		if auth.Signer, err = loadKey(o.SSHKey, b, stdin, out); err != nil {
			return nil, o, false, err
		}
	} else {
		usedPassword = true
		auth.Password = func() (string, error) {
			_, _ = fmt.Fprintf(out, "password for %s@%s: ", o.User, o.Address)
			if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
				pw, err := term.ReadPassword(int(f.Fd()))
				_, _ = fmt.Fprintln(out)
				return string(pw), err
			}
			return readLine(in)
		}
	}
	addr := net.JoinHostPort(o.Address, strconv.Itoa(o.SSHPort))
	conn, err := sshboot.Connect(ctx, o.sshTarget(addr, out), policy, auth)
	if err != nil {
		return nil, o, false, err
	}
	conn.Sudo = o.User != "root"
	return conn, o, usedPassword, nil
}

// loadKey reads the SSH key kvoadm logs in with. A key with a passphrase (as it should have) is
// taken from your ssh-agent when it's loaded there, or its passphrase is asked for once. A public
// key names a private key only your ssh-agent holds (one kept in a vault, say): the agent signs
// with that key, and only that one.
func loadKey(path string, pem []byte, stdin io.Reader, out io.Writer) (ssh.Signer, error) {
	if pub, _, _, _, err := ssh.ParseAuthorizedKey(pem); err == nil {
		sock := os.Getenv("SSH_AUTH_SOCK")
		if sock == "" {
			return nil, fmt.Errorf("%s is a public key and no ssh-agent is running (SSH_AUTH_SOCK is empty): start the one that holds its private key, or give the private key file", path)
		}
		if s := agentSigner(sock, pub); s != nil {
			return s, nil
		}
		return nil, fmt.Errorf("%s is a public key, and the ssh-agent at SSH_AUTH_SOCK doesn't hold its private key: load it there (ssh-add, or your vault), or give the private key file", path)
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err == nil {
		return signer, nil
	}
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" && missing.PublicKey != nil {
		if s := agentSigner(sock, missing.PublicKey); s != nil {
			return s, nil // the agent holds it: no passphrase needed here
		}
	}
	f, ok := stdin.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return nil, fmt.Errorf("%s has a passphrase: load it with ssh-add first (or run kvoadm in a terminal)", path)
	}
	_, _ = fmt.Fprintf(out, "passphrase for %s: ", path)
	pass, err := term.ReadPassword(int(f.Fd()))
	_, _ = fmt.Fprintln(out)
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	signer, err = ssh.ParsePrivateKeyWithPassphrase(pem, pass)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return signer, nil
}

// agentSigner is the ssh-agent's signer for pub, nil when the agent at sock can't be reached or
// doesn't hold it. The connection stays open for the signer's use.
func agentSigner(sock string, pub ssh.PublicKey) ssh.Signer {
	c, err := net.Dial("unix", sock)
	if err != nil {
		return nil
	}
	signers, _ := agent.NewClient(c).Signers()
	for _, s := range signers {
		if bytes.Equal(s.PublicKey().Marshal(), pub.Marshal()) {
			return s
		}
	}
	_ = c.Close()
	return nil
}

// inClusterFolders reports whether path is inside root/clusters (kvoadm's folders, where kvo's
// plain-user context never goes).
func inClusterFolders(root, path string) bool {
	rel, err := filepath.Rel(filepath.Join(root, "clusters"), path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// inFolder reports whether path is inside the folder dir.
func inFolder(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// UploadProgress tells how a program's upload to a host is going, about every tenth of it: a 60 MB
// kevasod takes minutes on a slow uplink, and nothing else is printed while it goes.
func UploadProgress(say func(string, ...any)) func(name string, sent, total int64) {
	const mb = 1 << 20
	return func(name string, sent, total int64) {
		if sent == total {
			say("uploaded %s (%.1f MB): checking its signature on the host", name, float64(total)/mb)
			return
		}
		say("uploading %s: %.1f of %.1f MB (%d%%)", name, float64(sent)/mb, float64(total)/mb, sent*100/total)
	}
}
