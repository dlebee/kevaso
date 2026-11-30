package kvoadm

// The cluster's control plane, from one command (design §3, ADR 0006):
//
//	kvoadm system install --host a=ADDR --host b=ADDR --host c=ADDR,db-only --kevasod PATH
//	kvoadm system add --host d=ADDR[,db-only] --kevasod PATH
//
// Each --host is [NAME=][USER@]ADDRESS[:PORT] and, after commas, its role (full, the default: a
// control plane; db-only: a vote in the store, no API) and what only that machine has
// (internal-ip=, external-ip=, host-key=, region=, zone=).
//
// The order of work: the shape is checked (two voters are refused), every machine is looked at
// (any ✗ stops everything, nothing changed), the first host is installed, the others join the
// store as learners, which have no vote, and only then are they promoted, one after the other, so
// the cluster is at exactly two voters for as short a time as it can be. Running the same command
// again goes on from what's done.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/admconfig"
	"kevaso.com/core/internal/etcd"
	"kevaso.com/core/internal/sshboot"
)

// hostSyntax is one --host of system install and system add, as the usage text shows it.
const hostSyntax = "[NAME=][USER@]ADDRESS[:PORT][,full|db-only][,internal-ip=IP][,external-ip=IP][,host-key=SHA256:…][,region=R][,zone=Z]"

const (
	systemInstallUsage = "kvoadm system install --host " + hostSyntax + " [--host …]… --kevasod PATH"
	systemAddUsage     = "kvoadm system add --host " + hostSyntax + " [--host …]… --kevasod PATH"
)

// SystemHost is one --host: the machine's options and its role.
type SystemHost struct {
	InitOptions
	Role         string // admconfig.RoleFull or admconfig.RoleDBOnly
	Region, Zone string
	ClusterDNS   string // --cluster-dns: the control plane's DNS name, on a new system node
}

func (h SystemHost) dbOnly() bool { return h.Role == admconfig.RoleDBOnly }

// hostArg is a --host value, read. Pure.
type hostArg struct {
	Name, User, Address              string
	Port                             int
	Role                             string
	InternalIP, ExternalIP, HostKey  string
	Region, Zone                     string
	portGiven, internalSet, extISSet bool
}

// parseHostArg reads [NAME=][USER@]ADDRESS[:PORT][,ROLE][,KEY=VALUE]…. Pure.
func parseHostArg(s string) (hostArg, error) {
	a := hostArg{Role: admconfig.RoleFull}
	bad := func(why string) (hostArg, error) {
		return a, fmt.Errorf("--host %s: %s (want %s)", s, why, hostSyntax)
	}
	parts := strings.Split(s, ",")
	target := parts[0]
	if name, rest, ok := strings.Cut(target, "="); ok {
		if name == "" || strings.ContainsAny(name, " @:/") {
			return bad("the name before = is one word")
		}
		a.Name, target = name, rest
	}
	switch target {
	case "":
		return bad("no address")
	case admconfig.RoleFull, admconfig.RoleDBOnly, admconfig.RoleWorker:
		return bad("the role goes after the address, as in " + dashOr(a.Name) + "=ADDRESS," + target)
	}
	if strings.HasPrefix(target, "-") {
		return bad("no address")
	}
	t, err := admconfig.ParseAddress(target, "root", 0)
	if err != nil {
		return bad(err.Error())
	}
	a.User, a.Address, a.Port, a.portGiven = t.User, t.Host, t.Port, t.Port != 0
	roleSeen := false
	for _, p := range parts[1:] {
		k, v, isKV := strings.Cut(p, "=")
		switch {
		case !isKV && (p == admconfig.RoleFull || p == admconfig.RoleDBOnly):
			if roleSeen {
				return bad("one role")
			}
			a.Role, roleSeen = p, true
		case !isKV && p == admconfig.RoleWorker:
			return bad("a worker isn't a system node: workers are added with kvoadm worker install")
		case !isKV || v == "":
			return bad(fmt.Sprintf("%q is not a role (full, db-only) or KEY=VALUE", p))
		case k == "internal-ip":
			a.InternalIP, a.internalSet = v, true
		case k == "external-ip":
			a.ExternalIP, a.extISSet = v, true
		case k == "host-key":
			a.HostKey = v
		case k == "region":
			a.Region = v
		case k == "zone":
			a.Zone = v
		default:
			return bad(fmt.Sprintf("unknown %q", k))
		}
	}
	return a, nil
}

// perHostFlags are the flags that say something about one machine: with several --host they go
// in the --host value instead. firstOnlyFlags are what only a cluster's first machine takes.
var (
	perHostFlags   = map[string]string{"--name": "NAME=ADDRESS", "--internal-ip": "internal-ip=IP", "--external-ip": "external-ip=IP", "--host-key": "host-key=SHA256:…", "--ssh-port": "ADDRESS:PORT", "--region": "region=R", "--zone": "zone=Z"}
	firstOnlyFlags = []string{"--api-server", "--user", "--store", "--worker", "--restore", "--no-hosts-added", "--host-added", "--replace-unit", "--runtime", "--loop-storage", "--storage-device", "--egress-extra-ca", "--openshell-gateway-scope"}
	oneHostFlags   = []string{"--worker", "--restore", "--no-hosts-added", "--host-added", "--replace-unit", "--runtime", "--loop-storage", "--storage-device", "--egress-extra-ca", "--openshell-gateway-scope"}
)

// parseSystem reads kvoadm system install's (install true) or system add's flags: one SystemHost
// per --host, in the order given, each with the flags all of them share. Pure.
func parseSystem(args []string, install bool) ([]SystemHost, error) {
	usage := systemAddUsage
	if install {
		usage = systemInstallUsage
	}
	var rest, raw []string
	clusterDNS, region, zone := "", "", ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--host", "--cluster-dns", "--region", "--zone":
			if i+1 >= len(args) {
				return nil, fmt.Errorf("%s needs a value", args[i])
			}
			i++
			switch args[i-1] {
			case "--host":
				raw = append(raw, args[i])
			case "--cluster-dns":
				clusterDNS = args[i]
			case "--region":
				region = args[i]
			case "--zone":
				zone = args[i]
			}
		default:
			rest = append(rest, args[i])
		}
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("which machine? give --host %s for each one\n%s", hostSyntax, usage)
	}
	has := func(flag string) bool { return slices.Contains(rest, flag) }
	if len(raw) > 1 {
		for flag, inline := range perHostFlags {
			if has(flag) || (flag == "--region" && region != "") || (flag == "--zone" && zone != "") {
				return nil, fmt.Errorf("%s says something about one machine, and there are %d: put it in that machine's --host instead (%s)", flag, len(raw), inline)
			}
		}
		for _, flag := range oneHostFlags {
			if has(flag) {
				if flag == "--worker" || flag == "--runtime" || flag == "--loop-storage" || flag == "--storage-device" {
					return nil, fmt.Errorf("%s goes with one --host: install the control planes first, then kvoadm host enable-worker HOST for each one that also runs silos", flag)
				}
				return nil, fmt.Errorf("%s goes with one --host", flag)
			}
		}
	}
	if !install {
		for _, flag := range firstOnlyFlags {
			if has(flag) {
				return nil, fmt.Errorf("%s is for a cluster's first machine (kvoadm system install): system add takes --host, --kevasod and the login flags", flag)
			}
		}
	}
	var out []SystemHost
	for n, r := range raw {
		a, err := parseHostArg(r)
		if err != nil {
			return nil, err
		}
		hostArgs := slices.Clone(rest)
		if a.Name != "" {
			hostArgs = append(hostArgs, "--name", a.Name)
		}
		if a.InternalIP != "" {
			hostArgs = append(hostArgs, "--internal-ip", a.InternalIP)
		}
		if a.ExternalIP != "" {
			hostArgs = append(hostArgs, "--external-ip", a.ExternalIP)
		}
		if a.HostKey != "" {
			hostArgs = append(hostArgs, "--host-key", a.HostKey)
		}
		if a.portGiven {
			hostArgs = append(hostArgs, "--ssh-port", strconv.Itoa(a.Port))
		}
		target := a.User + "@" + a.Address
		o, err := parseInitNoCredential(append(hostArgs, target))
		if err != nil {
			if len(raw) > 1 {
				return nil, fmt.Errorf("--host %s: %w", r, err)
			}
			return nil, err
		}
		h := SystemHost{InitOptions: o, Role: a.Role, Region: a.Region, Zone: a.Zone, ClusterDNS: clusterDNS}
		if h.Region == "" {
			h.Region = region
		}
		if h.Zone == "" {
			h.Zone = zone
		}
		if install && n == 0 && h.dbOnly() {
			return nil, fmt.Errorf("--host %s: the first host makes the cluster and serves its API: it's full. Put a full host first; db-only hosts come after it", r)
		}
		if h.dbOnly() && h.Worker {
			return nil, fmt.Errorf("--host %s: a db-only host runs no silos (--worker goes with a full one)", r)
		}
		for _, prev := range out {
			if prev.Name == h.Name {
				return nil, fmt.Errorf("two --host are named %s: give each machine its own name (NAME=ADDRESS)", h.Name)
			}
			if prev.Address == h.Address && prev.SSHPort == h.SSHPort {
				return nil, fmt.Errorf("--host %s and --host %s are the same machine (%s)", prev.Name, h.Name, net.JoinHostPort(h.Address, strconv.Itoa(h.SSHPort)))
			}
		}
		out = append(out, h)
	}
	if install && len(out) > 1 {
		if out[0].storeGiven && out[0].Store != "etcd" {
			return nil, errors.New("--store sqlite is for one host: several hosts keep the cluster's state in etcd")
		}
		out[0].Store = "etcd" // several system nodes: etcd from the start, no SQLite to move later
	}
	if len(out)-1 > etcd.MaxLearners {
		return nil, fmt.Errorf("%d hosts join at once at most, and this names %d: install the first %d, then add the rest with kvoadm system add", etcd.MaxLearners, len(out)-1, etcd.MaxLearners+1)
	}
	return out, nil
}

// CheckShape judges a control plane by its number of voters (full and db-only hosts alike),
// before any machine is touched: existing are the voters the cluster has, adding the ones this
// command brings. One is fine. Two is refused: the store needs a majority of its voters, so with
// two, losing either stops the cluster. Three or more is fine, and an even number gets a warning.
// Pure.
func CheckShape(existing, adding []string) (warning string, err error) {
	all := append(slices.Clone(existing), adding...)
	switch n := len(all); {
	case n == 2 && len(existing) == 0:
		return "", fmt.Errorf("2 hosts (%s) can't be a control plane: the store needs a majority of its voters to agree, and of two that is both, so losing either one stops the cluster (one host alone does better). Add a third host, full or db-only (--host NAME=ADDRESS,db-only), or install one host now and add two later (kvoadm system add)",
			strings.Join(all, ", "))
	case n == 2:
		return "", fmt.Errorf("adding %s would leave the cluster with 2 voters (%s): the store needs a majority of its voters to agree, and of two that is both, so losing either one stops the cluster. Add two hosts in the same command; the third can be db-only (--host NAME=ADDRESS,db-only)",
			strings.Join(adding, ", "), strings.Join(all, ", "))
	case n >= 4 && n%2 == 0:
		return fmt.Sprintf("%d voters (%s) survive the loss of %d, no more than %d would: an odd number is the better use of the machines", n, strings.Join(all, ", "), (n-1)/2, n-1), nil
	}
	return "", nil
}

// systemCmd dispatches kvoadm system install and system add.
func systemCmd(ctx context.Context, args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 || (args[0] != "install" && args[0] != "add") {
		return errors.New(systemInstallUsage + "\n" + systemAddUsage)
	}
	install := args[0] == "install"
	hosts, err := parseSystem(args[1:], install)
	if err != nil {
		return err
	}
	if install {
		return systemInstall(ctx, hosts, stdin, out)
	}
	return systemAdd(ctx, hosts, stdin, out)
}

// fromFolder fills in what every host of the command takes from the cluster folder: the cluster's
// name, the admin's name, the SSH key.
func fromFolder(kc *admconfig.Config, hosts []SystemHost) error {
	for i := range hosts {
		o := &hosts[i].InitOptions
		o.Cluster, o.clusterGiven = kc.Cluster(), false
		if !o.userGiven && kc.Local.Admin != "" {
			o.UserName = kc.Local.Admin
		}
		prepareTarget(kc, o)
		if err := needCredential(*o); err != nil {
			return err
		}
	}
	return nil
}

func hostNames(hosts []SystemHost) []string {
	out := make([]string, len(hosts))
	for i, h := range hosts {
		out[i] = h.Name
	}
	return out
}

// systemInstall is kvoadm system install: the folder's cluster on its first machines.
func systemInstall(ctx context.Context, hosts []SystemHost, stdin io.Reader, out io.Writer) error {
	say := func(f string, a ...any) { _, _ = fmt.Fprintf(out, "→ "+f+"\n", a...) }
	kc, err := loadCluster(ctx, clusterName(ctx))
	if err != nil {
		return fmt.Errorf("%w\nkvoadm system install starts from the cluster folder: run kvoadm init first", err)
	}
	if err := fromFolder(kc, hosts); err != nil {
		return err
	}
	first := hosts[0]
	// The shape, before any machine is touched.
	warning, err := CheckShape(nil, hostNames(hosts))
	if err != nil {
		return err
	}
	if warning != "" {
		_, _ = fmt.Fprintf(out, "! %s\n", warning)
	}
	// What the folder's cluster already is: a run after a failure goes on from there, and a
	// folder never gets a second cluster.
	firstDone, err := firstInstalled(ctx, kc, first)
	if err != nil {
		return err
	}
	if firstDone && first.ReplaceUnit {
		firstDone = false // asked for: the unit is written again from this run's flags
	}
	var c *client.Client
	var cluster []v1.Host
	if firstDone {
		if c, err = kc.Client(); err != nil {
			return err
		}
		if cluster, err = listHosts(ctx, c); err != nil {
			return err
		}
	}
	// Look at every machine there is work on, first: a ✗ on any stops everything.
	var look []*SystemHost
	for i := range hosts {
		if i == 0 && firstDone {
			continue
		}
		if m := memberOf(cluster, hosts[i].Name); i > 0 && (m == "voter" || m == "learner") {
			continue // joined already: nothing is installed on it
		}
		look = append(look, &hosts[i])
	}
	if err := lookAll(ctx, look, stdin, out); err != nil {
		return err
	}
	if firstDone {
		say("%s is already cluster %s's control plane and Ready: not installed again", first.Name, kc.Cluster())
	} else {
		if len(hosts) > 1 {
			_, _ = fmt.Fprintf(out, "\n%s: the first host, installed in full\n", first.Name)
		}
		if err := installFirst(ctx, kc, hosts[0].InitOptions, stdin, out); err != nil {
			return err
		}
	}
	if len(hosts) == 1 {
		if firstDone {
			say("nothing to do (--replace-unit writes %s's unit again from this run's flags)", first.Name)
		}
		return nil
	}
	if c, err = kc.Client(); err != nil {
		return err
	}
	return growCluster(ctx, kc, c, hosts[1:], stdin, out)
}

// firstInstalled says whether the folder's cluster already runs on first (done: nothing to
// install). A folder whose cluster has a machine never gets a second cluster: a first host that
// isn't one of its hosts is refused.
func firstInstalled(ctx context.Context, kc *admconfig.Config, first SystemHost) (bool, error) {
	if kc.Server() == "" || first.Restore != "" {
		return false, nil // no machine yet; or a restore, which says itself what it brings back
	}
	second := func(have []string) error {
		return fmt.Errorf("cluster %s already has a control plane (%s), and %s isn't one of its hosts: one folder is one cluster. Add the machine to it (kvoadm system add --host …), or make another cluster's folder first (kvoadm init --cluster OTHER)",
			kc.Cluster(), strings.Join(have, ", "), first.Name)
	}
	var planes []string
	for _, n := range kc.HostNames() {
		if r := kc.Shared.Hosts[n].Role; r == admconfig.RoleFull || r == admconfig.RoleDBOnly {
			planes = append(planes, n)
		}
	}
	if c, err := kc.Client(); err == nil {
		qctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if hosts, err := listHosts(qctx, c); err == nil {
			planes = nil
			for i := range hosts {
				h := &hosts[i]
				if h.Spec.Components.ControlPlane == nil {
					continue
				}
				planes = append(planes, h.Name)
				if h.Name == first.Name {
					return meta.IsTrue(h.Status.Conditions, "Ready") && h.Status.ControlPlane != nil, nil
				}
			}
			return false, second(planes)
		}
	}
	// The API doesn't answer (an install that stopped before it came up, or a machine being set
	// up again): go on only on the folder's own first machine.
	if inv, ok := kc.Shared.Hosts[first.Name]; ok && inv.Role == admconfig.RoleFull {
		return false, nil
	}
	if len(planes) == 0 { // credentials written, the host not recorded yet: the same install, again
		return false, nil
	}
	return false, second(planes)
}

// memberOf is a host's place in the store as the cluster shows it: "voter", "learner", "declared"
// (a system node that hasn't joined), or "" when the cluster has no such system node.
func memberOf(hosts []v1.Host, name string) string {
	for i := range hosts {
		h := &hosts[i]
		if h.Name != name || h.Spec.Components.ControlPlane == nil {
			continue
		}
		if cp := h.Status.ControlPlane; cp != nil && cp.Member != "" {
			return cp.Member
		}
		return "declared"
	}
	return ""
}

// lookAll logs in to every machine and shows what's on it, changing nothing. A ✗ on any of them
// stops the command before anything is installed anywhere. Each host then carries the host key it
// showed (confirmed once) and counts as looked at.
func lookAll(ctx context.Context, hosts []*SystemHost, stdin io.Reader, out io.Writer) error {
	if len(hosts) == 0 {
		return nil
	}
	in := bufio.NewReader(stdin)
	var unfit []string
	dry := false
	for _, h := range hosts {
		dry = dry || h.DryRun
		if len(hosts) > 1 {
			_, _ = fmt.Fprintf(out, "%s (%s, %s):", h.Name, net.JoinHostPort(h.Address, strconv.Itoa(h.SSHPort)), h.Role)
		}
		conn, _, err := dialHost(ctx, h.InitOptions, in, stdin, out)
		if err != nil {
			return fmt.Errorf("%s: %w\nnothing was changed on any machine", h.Name, err)
		}
		facts, fit, err := inspectMachine(ctx, conn, h.Kevasod, out)
		h.HostKey = conn.Fingerprint
		_ = conn.Close()
		if err != nil {
			return fmt.Errorf("%s: %w\nnothing was changed on any machine", h.Name, err)
		}
		if facts["os_id"] == "macos" {
			_, _ = fmt.Fprintf(out, "  ✗ a Mac is a worker, not a system node: control planes run on Linux\n")
			fit = false
		}
		if !fit {
			unfit = append(unfit, h.Name)
		}
		h.looked = true
	}
	switch {
	case len(unfit) > 0 && len(hosts) > 1:
		return fmt.Errorf("fix the ✗ lines on %s first: nothing was changed on any machine", strings.Join(unfit, ", "))
	case len(unfit) > 0:
		return errors.New("fix the ✗ lines first: nothing was changed")
	case dry:
		return ErrDryRun
	}
	return nil
}

// systemAdd is kvoadm system add: more system nodes for the cluster the folder is of.
func systemAdd(ctx context.Context, hosts []SystemHost, stdin io.Reader, out io.Writer) error {
	say := func(f string, a ...any) { _, _ = fmt.Fprintf(out, "→ "+f+"\n", a...) }
	c, kc, err := adminClient(ctx, clusterName(ctx))
	if err != nil {
		return err
	}
	if err := fromFolder(kc, hosts); err != nil {
		return err
	}
	cluster, err := listHosts(ctx, c)
	if err != nil {
		return err
	}
	noteUnlisted(kc, cluster, out)
	var existing, adding []string
	var look []*SystemHost
	named := map[string]bool{}
	for i := range hosts {
		h := &hosts[i]
		named[h.Name] = true
		for j := range cluster {
			if cluster[j].Name == h.Name && cluster[j].Spec.Components.ControlPlane == nil {
				return fmt.Errorf("%s is already a host of cluster %s, a worker: kvoadm host install %s control-plane makes it a system node too", h.Name, kc.Cluster(), h.Name)
			}
		}
		switch memberOf(cluster, h.Name) {
		case "voter":
			say("%s already votes in the store: nothing to do for it", h.Name)
			existing = append(existing, h.Name)
			continue
		case "", "declared": // a learner joined already: nothing is installed on it
			look = append(look, h)
		}
		adding = append(adding, h.Name)
	}
	for i := range cluster {
		if cluster[i].Spec.Components.ControlPlane != nil && !named[cluster[i].Name] && cluster[i].DeletionTimestamp == nil {
			existing = append(existing, cluster[i].Name)
		}
	}
	if len(adding) == 0 {
		return nil
	}
	warning, err := CheckShape(existing, adding)
	if err != nil {
		return err
	}
	if warning != "" {
		_, _ = fmt.Fprintf(out, "! %s\n", warning)
	}
	if err := lookAll(ctx, look, stdin, out); err != nil {
		return err
	}
	return growCluster(ctx, kc, c, hosts, stdin, out)
}

// growCluster joins hosts to the cluster's store and makes them voters: the store on etcd first
// (a single SQLite node is moved), each host joined as a learner, held one, and, once all of
// them have joined, promoted one after the other. A host that already votes is left alone, one
// that already joined is only promoted: the command can be run again after a failure.
func growCluster(ctx context.Context, kc *admconfig.Config, c *client.Client, hosts []SystemHost, stdin io.Reader, out io.Writer) error {
	say := func(f string, a ...any) { _, _ = fmt.Fprintf(out, "→ "+f+"\n", a...) }
	cluster, err := listHosts(ctx, c)
	if err != nil {
		return err
	}
	var pending []SystemHost
	for _, h := range hosts {
		if memberOf(cluster, h.Name) != "voter" {
			pending = append(pending, h)
		}
	}
	if len(pending) == 0 {
		return finishGrow(ctx, kc, c, hosts, say)
	}
	if err := ensureEtcd(ctx, c, kc, cluster, hosts[0].InitOptions, stdin, out, say); err != nil {
		return err
	}
	if cluster, err = listHosts(ctx, c); err != nil { // the store may just have moved
		return err
	}
	// Join, one machine after the other. None gets a vote yet.
	for _, h := range pending {
		_, _ = fmt.Fprintf(out, "\n%s: joining the store as a learner (%s)\n", h.Name, h.Role)
		if memberOf(cluster, h.Name) == "learner" {
			say("%s joined in an earlier run: it's a learner, waiting to be promoted", h.Name)
			continue
		}
		if err := joinHeld(ctx, c, kc, h, apiServers(cluster), stdin, out, say); err != nil {
			return fmt.Errorf("%s: %w\n%s", h.Name, err, resumeHint(pending))
		}
	}
	for _, h := range pending {
		if err := waitMember(ctx, c, h.Name, "learner", 5*time.Minute); err != nil {
			return fmt.Errorf("%w\n%s", err, resumeHint(pending))
		}
	}
	say("%s joined the store as learner(s): no vote yet, the cluster still decides with the voters it had", strings.Join(hostNames(pending), ", "))
	// Promote, one after the other: each is a voter before the next one is asked for.
	_, _ = fmt.Fprintln(out)
	for _, h := range pending {
		if err := setHold(ctx, c, h.Name, false); err != nil {
			return fmt.Errorf("promote %s: %w\n%s", h.Name, err, resumeHint(pending))
		}
		if err := waitMember(ctx, c, h.Name, "voter", 5*time.Minute); err != nil {
			return fmt.Errorf("%w\n%s", err, resumeHint(pending))
		}
		if h.dbOnly() {
			say("%s promoted: it votes in the store (db-only: no API, no controllers)", h.Name)
		} else {
			say("%s promoted: it votes in the store", h.Name)
		}
	}
	return finishGrow(ctx, kc, c, hosts, say)
}

// resumeHint says what a stopped command left and how to go on.
func resumeHint(pending []SystemHost) string {
	return fmt.Sprintf("Nothing is lost: a host that joined stays a learner, with no vote, until it's promoted. Run the same command again to go on from here (%s).", strings.Join(hostNames(pending), ", "))
}

// finishGrow writes every API address into kvoadm's and kvo's contexts, waits for the new full
// hosts to serve, and says what the control plane is now.
func finishGrow(ctx context.Context, kc *admconfig.Config, c *client.Client, hosts []SystemHost, say func(string, ...any)) error {
	for _, h := range hosts {
		if h.dbOnly() {
			continue
		}
		url, err := waitAPI(ctx, c, h.Name, 5*time.Minute)
		if err != nil {
			return err
		}
		say("%s serves the API at %s", h.Name, url)
		addServer(kc, url, say)
	}
	cluster, err := listHosts(ctx, c)
	if err != nil {
		return err
	}
	var voters, others []string
	for i := range cluster {
		h := &cluster[i]
		if h.Spec.Components.ControlPlane == nil {
			continue
		}
		role, silos := hostRole(h)
		line := h.Name + " (" + roleText(role, silos) + ")"
		if memberOf(cluster, h.Name) == "voter" {
			voters = append(voters, line)
			// The inventory is the cluster's: a host joined in an earlier run is in it too.
			_ = kc.Update(func(cfg *admconfig.Config) error { cfg.SetRole(h.Name, role, silos); return nil })
		} else {
			others = append(others, h.Name)
		}
	}
	say("cluster %s's control plane: %d voter(s): %s", kc.Cluster(), len(voters), strings.Join(voters, ", "))
	if len(others) > 0 {
		say("not voting yet: %s (a learner until kvoadm system add --host … is run for it again)", strings.Join(others, ", "))
	}
	say("the hosts are in %s; kvoadm and kvo fail over between %s", kc.SharedPath(), kc.Server())
	return nil
}

// joinHeld sets one machine up as a system node that joins the store as a learner and stays one
// (etcd.AnnotationHoldLearner) until growCluster promotes it.
func joinHeld(ctx context.Context, c *client.Client, kc *admconfig.Config, h SystemHost, servers []string, stdin io.Reader, out io.Writer, say func(string, ...any)) error {
	o := HostAddOptions{InitOptions: h.InitOptions, StateOnly: h.dbOnly(), Region: h.Region, Zone: h.Zone, ClusterDNS: h.ClusterDNS, Install: "control-plane"}
	o.Cluster, o.keys = kc.Cluster(), kc.Folder()
	host := &v1.Host{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Host"},
		ObjectMeta: meta.ObjectMeta{Name: o.Name, Annotations: map[string]string{etcd.AnnotationHoldLearner: "true"}},
		Spec: v1.HostSpec{InternalIP: o.InternalIP, ExternalIP: o.ExternalIP, Region: o.Region, Zone: o.Zone,
			Components: v1.HostComponents{ControlPlane: &v1.ControlPlaneSpec{StateOnly: o.StateOnly}}}}
	switch err := c.Create(ctx, host); {
	case client.IsAlreadyExists(err): // declared by a run that stopped: held all the same
		if err := setHold(ctx, c, o.Name, true); err != nil {
			return err
		}
	case err != nil:
		return fmt.Errorf("register host %s: %w", o.Name, err)
	}
	say("host %s registered (%s)", o.Name, h.Role)
	var tok client.JoinTokenResponse
	if err := c.Call(ctx, http.MethodPost, "/admin/join-tokens", client.JoinTokenRequest{Host: o.Name, Roles: []string{roleSystemNode}}, &tok); err != nil {
		return err
	}
	conn, err := bootstrap(ctx, o.InitOptions, kc.Folder(), stdin, out, say)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := installSystemNode(ctx, conn, o, kc.CAPEM(), tok.Token, servers, false); err != nil {
		return err
	}
	say("kevasod started on %s: it joins the store as a learner", o.Name)
	target := fmt.Sprintf("%s@%s", o.User, net.JoinHostPort(o.Address, strconv.Itoa(o.SSHPort)))
	if err := annotateSSH(ctx, c, o.Name, target, conn.Fingerprint); err != nil {
		say("couldn't record how to reach %s (%v)", o.Name, err)
	}
	recordHost(kc, o.Name, h.Role, false, target, conn.Fingerprint, say)
	syncAdminsTo(ctx, kc, conn, o.InitOptions, say)
	if err := waitMember(ctx, c, o.Name, "learner", 5*time.Minute); err != nil {
		journal, _ := conn.Run(context.Background(), "journalctl -u kevasod -n 20 --no-pager", nil)
		return fmt.Errorf("%w\nkevasod on the host:\n%s", err, journal)
	}
	return nil
}

// setHold puts etcd.AnnotationHoldLearner on a Host (hold) or takes it off (the member controller
// then promotes its learner).
func setHold(ctx context.Context, c *client.Client, name string, hold bool) error {
	for attempt := 0; ; attempt++ {
		var h v1.Host
		if err := c.Get(ctx, "Host", "", name, &h); err != nil {
			return err
		}
		if h.Spec.Components.ControlPlane == nil {
			return fmt.Errorf("%s is a host of this cluster already, and not a system node: kvoadm host install %s control-plane makes it one", name, name)
		}
		if (h.Annotations[etcd.AnnotationHoldLearner] == "true") == hold {
			return nil
		}
		if hold {
			if h.Annotations == nil {
				h.Annotations = map[string]string{}
			}
			h.Annotations[etcd.AnnotationHoldLearner] = "true"
		} else {
			delete(h.Annotations, etcd.AnnotationHoldLearner)
		}
		err := c.Update(ctx, &h)
		if err == nil || !client.IsConflict(err) || attempt > 5 {
			return err
		}
	}
}

// waitMember waits until the cluster shows host as a store member of that kind ("learner": a
// voter counts too, it's past it).
func waitMember(ctx context.Context, c *client.Client, name, want string, d time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	last := ""
	for {
		var h v1.Host
		if err := c.Get(ctx, "Host", "", name, &h); err == nil && h.Status.ControlPlane != nil {
			last = h.Status.ControlPlane.Member
			if last == want || last == "voter" {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("host %s isn't a %s of the store after %v (the cluster shows it as %q)", name, want, d, dashOr(last))
		case <-time.After(time.Second):
		}
	}
}

// waitAPI waits for a full system node to be Ready and report its API URL.
func waitAPI(ctx context.Context, c *client.Client, name string, d time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	for {
		var h v1.Host
		if err := c.Get(ctx, "Host", "", name, &h); err == nil && meta.IsTrue(h.Status.Conditions, "Ready") && h.Status.ControlPlane != nil && h.Status.ControlPlane.APIURL != "" {
			return h.Status.ControlPlane.APIURL, nil
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("host %s votes in the store but isn't Ready with an API after %v: see journalctl -u kevasod on it", name, d)
		case <-time.After(time.Second):
		}
	}
}

// ensureEtcd makes the cluster ready for more system nodes: its state in etcd, with a peer
// listener. A cluster on SQLite (one control plane) is moved, once: its kevasod restarts, the API
// is away a moment, and silos keep running.
func ensureEtcd(ctx context.Context, c *client.Client, kc *admconfig.Config, cluster []v1.Host, base InitOptions, stdin io.Reader, out io.Writer, say func(string, ...any)) error {
	reporting := 0
	for i := range cluster {
		h := &cluster[i]
		cp := h.Status.ControlPlane
		if h.Spec.Components.ControlPlane == nil || cp == nil || cp.Store == "" {
			continue
		}
		reporting++
		if cp.Store == "etcd" && cp.PeerURL != "" {
			continue
		}
		say("cluster %s keeps its state in %s on %s, with no peer listener: moving it to etcd first (the API restarts once; silos keep running)", kc.Cluster(), cp.Store, h.Name)
		login := InitOptions{SSHKey: base.SSHKey, Password: base.Password, HostKeyFirstUse: base.HostKeyFirstUse, keys: kc.Folder()}
		conn, used, err := dialHostAt(ctx, kc, h, login, stdin, out)
		if err != nil {
			return fmt.Errorf("moving %s's store to etcd: %w", h.Name, err)
		}
		err = migrateStore(ctx, c, conn, used.Address, say)
		_ = conn.Close()
		if err != nil {
			return err
		}
	}
	if reporting == 0 {
		return errors.New("no control plane reports its store yet: is the cluster up (kvoadm host list)?")
	}
	return nil
}

// migrateStore switches the control plane conn is logged in to onto etcd with a peer listener:
// once, before a second system node joins. Its kevasod restarts (the API is away a moment,
// watches re-list); store.db moves into etcd on that start.
func migrateStore(ctx context.Context, c *client.Client, conn *sshboot.Conn, address string, say func(string, ...any)) error {
	unit, err := conn.Run(ctx, "cat /etc/systemd/system/kevasod.service", nil)
	if err != nil {
		return err
	}
	name := unitFlag(string(unit), "--name")
	peerO := InitOptions{
		InternalIP: unitFlag(string(unit), "--internal-ip"),
		ExternalIP: unitFlag(string(unit), "--external-ip"),
		Address:    address,
	}
	listen, advertise := etcdPeers(peerO)
	updated, changed, err := WithEtcd(string(unit), listen, advertise)
	if err != nil {
		return err
	}
	if !changed {
		say("%s already keeps its state in etcd with a peer listener", name)
		return nil
	}
	if err := conn.InstallUnit(ctx, "kevasod.service", []byte(updated)); err != nil {
		return err
	}
	say("%s restarted with --store etcd (store.db moves into etcd on this start; watchers re-list)", name)
	wctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	for {
		var h v1.Host
		if err := c.Get(wctx, "Host", "", name, &h); err == nil && h.Status.ControlPlane != nil && h.Status.ControlPlane.Store == "etcd" && h.Status.ControlPlane.PeerURL != "" {
			say("%s keeps its state in etcd, peers at %s: more system nodes can join", name, h.Status.ControlPlane.PeerURL)
			return nil
		}
		select {
		case <-wctx.Done():
			journal, _ := conn.Run(context.Background(), "journalctl -u kevasod -n 20 --no-pager", nil)
			return fmt.Errorf("%s didn't report an etcd store in 3 minutes\nkevasod on the host:\n%s", name, journal)
		case <-time.After(2 * time.Second):
		}
	}
}
