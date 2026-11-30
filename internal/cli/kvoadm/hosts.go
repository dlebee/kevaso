package kvoadm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/admconfig"
	"kevaso.com/core/internal/fence"
	"kevaso.com/core/internal/moves"
	"kevaso.com/core/internal/sshboot"
)

// HostAddOptions are kvoadm worker install's flags, on top of init's SSH ones.
type HostAddOptions struct {
	InitOptions
	Labels       map[string]string
	Region       string
	Zone         string
	Runtimes     []string
	AdminCluster string // --cluster: the kvoadm cluster folder to act from (loadCluster)
	ServerForIt  string // the API URL as the new host reaches it (default: the context's)
	BehindNAT    bool   // nothing unsolicited reaches it (a box at home)
	Install      string // worker (default) | control-plane
	StateOnly    bool   // with control-plane: a light system node (systemnodes.go)
	ClusterDNS   string // the control plane's DNS name, on a new system node

	runtimesGiven bool // --runtime was said (a Mac's default is tart, not cloud-hypervisor)
}

func parseHostAdd(args []string) (HostAddOptions, error) {
	o := HostAddOptions{Labels: map[string]string{}}
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		val := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", a)
			}
			i++
			return args[i], nil
		}
		var err error
		var v string
		switch a {
		case "--install":
			if v, err = val(); err == nil && v != "worker" && v != "control-plane" {
				err = errors.New("--install worker or --install control-plane")
			}
			o.Install = v
		case "--state-only", "--db-only":
			return o, errors.New(a + " isn't a worker's flag: a db-only system node is added with kvoadm system add --host [NAME=][USER@]ADDRESS,db-only")
		case "--cluster-dns":
			o.ClusterDNS, err = val()
		case "--label":
			if v, err = val(); err == nil {
				k, lv, ok := strings.Cut(v, "=")
				if !ok {
					err = fmt.Errorf("--label %q: want key=value", v)
				}
				o.Labels[k] = lv
				if errs := v1.HostLabelProblems("--label", map[string]string{k: lv}); ok && len(errs) > 0 {
					err = errors.New(errs[0])
				}
			}
		case "--region":
			o.Region, err = val()
		case "--zone":
			o.Zone, err = val()
		case "--runtime":
			if v, err = val(); err == nil {
				o.Runtimes = append(o.Runtimes, v)
				o.runtimesGiven = true
			}
		case "--cluster":
			o.AdminCluster, err = val()
		case "--server":
			o.ServerForIt, err = val()
		case "--behind-nat":
			o.BehindNAT = true
		default:
			rest = append(rest, a)
		}
		if err != nil {
			return o, err
		}
	}
	init, err := parseInitNoCredential(rest)
	if err != nil {
		return o, err
	}
	o.InitOptions = init
	switch {
	case len(o.Runtimes) == 0:
		o.Runtimes = []string{"cloud-hypervisor"} // a Mac's default (tart) is set once the machine is read
	case len(o.Runtimes) == 1 && o.Runtimes[0] == "none":
		o.Runtimes = nil // a worker with no runtime yet (e.g. a box without KVM, for now)
	}
	return o, nil
}

// WorkerUnit is the systemd unit of a worker-only host.
func WorkerUnit(o HostAddOptions, server string) string {
	args := []string{"worker", "--name", o.Name, "--server", server}
	for _, r := range o.Runtimes {
		args = append(args, "--runtime", r)
	}
	if len(o.Runtimes) == 0 {
		args = append(args, "--runtime", "none")
	}
	args = append(args, workerHostArgs(o.InitOptions)...)
	return `[Unit]
Description=Kevaso worker (kevasod)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/kevasod ` + strings.Join(args, " ") + `
Restart=always
RestartSec=2
StateDirectory=kevaso
StateDirectoryMode=0700

[Install]
WantedBy=multi-user.target
`
}

// FenceUnitName is the fence's unit, separate from kevasod.service.
const FenceUnitName = "kevaso-fence.service"

// FenceUnit is the fence (kevasod fence-watch) of a host that runs silos with these runtimes.
func FenceUnit(runtimes []string) string {
	if len(runtimes) == 0 {
		runtimes = []string{"cloud-hypervisor"} // the worker's default (workerArgs)
	}
	return fence.Unit(runtimes, fence.DefaultAfter)
}

// UnitFile is a systemd unit kvoadm installs.
type UnitFile struct{ Name, Text string }

// UnitsFor is what a host gets: kevasod's unit and, wherever a worker runs, the fence, a worker
// on a control plane included. Whether the fence ever stops anything is the agent's call
// (fence.Applies, in the record), kept current as system nodes come and go, so a one-node
// cluster that grows to three system nodes is covered without reinstalling anything. Pure.
func UnitsFor(kevasod string, worker bool, runtimes []string) []UnitFile {
	us := []UnitFile{{"kevasod.service", kevasod}}
	if worker {
		us = append(us, UnitFile{FenceUnitName, FenceUnit(runtimes)})
	}
	return us
}

func installUnits(ctx context.Context, conn *sshboot.Conn, us []UnitFile) error {
	for _, u := range us {
		if err := conn.InstallUnit(ctx, u.Name, []byte(u.Text)); err != nil {
			return err
		}
	}
	return nil
}

// loadCluster reads kvoadm's config for the cluster a command acts on (admconfig.Locate):
// --cluster-dir, else $KVOADM_CLUSTER_DIR, else a cluster.yaml in the current directory or a
// parent, else ~/.kevaso/clusters/NAME (--cluster, else $KVOADM_CLUSTER, else the only one).
// Never kvo's current context.
func loadCluster(ctx context.Context, cluster string) (*admconfig.Config, error) {
	dir, err := admconfig.Locate(admconfig.Where{Dir: clusterDir(ctx), Cluster: cluster})
	if err != nil {
		return nil, err
	}
	return admconfig.LoadDir(dir)
}

// adminClient connects as the admin of a cluster (loadCluster picks it).
func adminClient(ctx context.Context, cluster string) (*client.Client, *admconfig.Config, error) {
	cfg, err := loadCluster(ctx, cluster)
	if err != nil {
		return nil, nil, err
	}
	c, err := cfg.Client()
	if err != nil {
		return nil, nil, err
	}
	return c, cfg, nil
}

// hostAdd sets up a fresh machine as a worker of the cluster (--cluster): the Host object, a
// one-time join token, the same SSH bootstrap as init, and `kevasod worker`, which joins and from
// then on only dials out.
func hostAdd(ctx context.Context, o HostAddOptions, stdin io.Reader, out io.Writer) error {
	say := func(f string, a ...any) { _, _ = fmt.Fprintf(out, "→ "+f+"\n", a...) }
	c, kc, err := adminClient(ctx, o.AdminCluster)
	if err != nil {
		return err
	}
	prepareTarget(kc, &o.InitOptions) // the cluster folder's SSH key, before the first login
	if err := needCredential(o.InitOptions); err != nil {
		return err
	}
	if hosts, err := listHosts(ctx, c); err == nil {
		noteUnlisted(kc, hosts, out)
	}
	look := o.InitOptions
	look.DryRun = false // a dry run shows what would be installed too, then stops
	facts, err := lookFirst(ctx, look, stdin, out)
	if err != nil {
		return err
	}
	mac := facts["os_id"] == "macos"
	if mac {
		given := o
		if !o.runtimesGiven {
			given.Runtimes = nil
		}
		if bad := macRefusals(given); len(bad) > 0 {
			return fmt.Errorf("not on a Mac: %s", strings.Join(bad, "; "))
		}
	}
	// What the flags left out, from what's on the machine: asked in a terminal, proposed otherwise.
	ask := stdin
	if o.DryRun {
		ask = strings.NewReader("")
	}
	if _, err := planWorker(&o, facts, true, ask, out); err != nil {
		return err
	}
	say("the same, with no question: %s", WorkerCommand(o))
	if o.DryRun {
		return ErrDryRun
	}
	o.looked = true
	ca := kc.CAPEM()
	server := o.ServerForIt
	if server == "" {
		server = kc.Server()
	}
	home := kc.Folder() // the cluster's keys: the signing key and kvoadm's SSH key hosts pin
	o.keys = home

	// 1. The Host, as declared (kvo get hosts shows it NotReady until its kevasod reports).
	runtimes := make([]v1.RuntimeSpec, 0, len(o.Runtimes))
	for _, r := range o.Runtimes {
		runtimes = append(runtimes, v1.RuntimeSpec{Name: r})
	}
	h := &v1.Host{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Host"}, ObjectMeta: meta.ObjectMeta{Name: o.Name},
		Spec: v1.HostSpec{InternalIP: o.InternalIP, ExternalIP: o.ExternalIP, Region: o.Region, Zone: o.Zone, Network: v1.HostNetwork{BehindNAT: o.BehindNAT},
			Components: v1.HostComponents{Worker: &v1.WorkerSpec{Labels: o.Labels, Runtimes: runtimes}}}}
	if err := c.Create(ctx, h); err != nil && !client.IsAlreadyExists(err) {
		return fmt.Errorf("register host %s: %w", o.Name, err)
	}
	say("host %s registered (worker; region %s)", o.Name, dashOr(o.Region))

	// 2. A one-time join token, only for this host and role.
	var tok client.JoinTokenResponse
	if err := c.Call(ctx, http.MethodPost, "/admin/join-tokens", client.JoinTokenRequest{Host: o.Name, Roles: []string{"worker"}}, &tok); err != nil {
		return err
	}

	// 3. The machine: SSH once, as for init.
	conn, err := bootstrap(ctx, o.InitOptions, home, stdin, out, say)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Run(ctx, "install -d -m 0755 /etc/kevaso", nil); err != nil {
		return err
	}
	if err := conn.Upload(ctx, "/etc/kevaso/ca.crt", ca, 0o644); err != nil {
		return err
	}
	if err := conn.Upload(ctx, "/etc/kevaso/join-token", []byte(tok.Token), 0o600); err != nil {
		return err
	}
	if mac {
		if err := installMacWorker(ctx, conn, o, server, say); err != nil {
			return err
		}
	} else {
		// Its fence, a unit of its own: when this host's agent can no longer vouch for its silos (cut
		// off, or not running), it stops those the control plane may start elsewhere.
		if err := installUnits(ctx, conn, UnitsFor(WorkerUnit(o, server), true, o.Runtimes)); err != nil {
			return err
		}
		say("worker started (kevasod.service), joining %s; fence started (%s)", server, FenceUnitName)
	}
	// How kvoadm reaches it, kept on its Host (and so in backups): kvoadm system install --restore uses it to
	// reconnect the worker to a restored control plane.
	target := fmt.Sprintf("%s@%s", o.User, net.JoinHostPort(o.Address, strconv.Itoa(o.SSHPort)))
	if err := annotateSSH(ctx, c, o.Name, target, conn.Fingerprint); err != nil {
		say("couldn't record how to reach %s (%v): after a restore, reconnect it with kvoadm host reconnect", o.Name, err)
	}
	recordHost(kc, o.Name, admconfig.RoleWorker, false, target, conn.Fingerprint, say)
	syncAdminsTo(ctx, kc, conn, o.InitOptions, say)

	// 4. It joins and reports.
	if err := waitHostReady(ctx, c, o.Name, 3*time.Minute); err != nil {
		logs := "journalctl -u kevasod -n 20 --no-pager"
		if mac {
			logs = "tail -n 20 " + MacLog
		}
		journal, _ := conn.Run(ctx, logs, nil)
		return fmt.Errorf("%w\nkevasod on the host:\n%s", err, journal)
	}
	say("host %s is Ready (it dials out to the control plane; nothing listens on it). Its runtimes install next: kvoadm kvo watch hosts", o.Name)
	return nil
}

func annotateSSH(ctx context.Context, c *client.Client, name, target, hostKey string) error {
	for attempt := 0; ; attempt++ {
		var h v1.Host
		if err := c.Get(ctx, "Host", "", name, &h); err != nil {
			return err
		}
		if h.Annotations == nil {
			h.Annotations = map[string]string{}
		}
		h.Annotations[AnnotationSSH], h.Annotations[AnnotationSSHHostKey] = target, hostKey
		err := c.Update(ctx, &h)
		if err == nil || !client.IsConflict(err) || attempt > 5 {
			return err
		}
	}
}

func dashOr(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// hostList prints the cluster's hosts, the way design §3.4 shows them.
func hostList(ctx context.Context, kctx string, out io.Writer) error {
	c, kc, err := adminClient(ctx, kctx)
	if err != nil {
		return err
	}
	l, err := c.List(ctx, "Host", "")
	if err != nil {
		return err
	}
	var all []v1.Host
	defer func() { noteUnlisted(kc, all, out) }()
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tINTERNAL IP\tEXTERNAL IP\tREGION\tZONE\tLABELS\tROLE\tSTATUS")
	for _, raw := range l.Items {
		obj, _, err := v1.Decode(raw)
		if err != nil {
			return err
		}
		h := obj.(*v1.Host)
		all = append(all, *h)
		labels := ""
		if h.Spec.Components.Worker != nil {
			labels = labelList(h.Spec.Components.Worker.Labels)
		}
		role := roleText(hostRole(h))
		if cp := h.Status.ControlPlane; cp != nil && cp.Member == "learner" {
			role += " (a learner: no vote yet)"
		}
		st := "NotReady"
		if c := meta.FindCondition(h.Status.Conditions, "Ready"); c != nil {
			st = map[meta.ConditionStatus]string{meta.ConditionTrue: "Ready", meta.ConditionFalse: "NotReady", meta.ConditionUnknown: "Unknown"}[c.Status]
			if c.Status != meta.ConditionTrue && c.Message != "" {
				st += " (" + c.Message + ")"
			}
		}
		if h.Spec.Unschedulable {
			st += " · cordoned"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", h.Name, dashOr(h.Internal()), dashOr(h.External()), dashOr(h.Spec.Region), dashOr(h.Spec.Zone), dashOr(labels), role, st)
	}
	return tw.Flush()
}

// hostCmd dispatches kvoadm worker install|list|… .
func hostCmd(ctx context.Context, args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("host needs install, uninstall, remove, confirm-off, enable-worker, reconnect, list, sync, label, drain, uncordon, addresses, ssh, trust-control-plane or kept")
	}
	switch args[0] {
	case "add":
		return errors.New("kvoadm host add is gone: a worker is set up with kvoadm worker install --host [NAME=][USER@]ADDRESS --kevasod PATH, a system node with kvoadm system add --host [NAME=][USER@]ADDRESS[,db-only] --kevasod PATH")
	case "enable-worker":
		return enableWorker(ctx, args[1:], stdin, out)
	case "install", "uninstall":
		if len(args) < 3 || args[2] != "control-plane" {
			return fmt.Errorf("host %s HOST control-plane [--db-only] (workers: kvoadm worker install / host enable-worker)", args[0])
		}
		o, kctx := HostAddOptions{}, ""
		for i := 3; i < len(args); i++ {
			switch {
			case args[i] == "--db-only":
				o.StateOnly = true
			case args[i] == "--ssh-key" && i+1 < len(args):
				o.SSHKey = args[i+1]
				i++
			case args[i] == "--cluster" && i+1 < len(args):
				kctx = args[i+1]
				i++
			default:
				return fmt.Errorf("unknown flag %s", args[i])
			}
		}
		o.AdminCluster = kctx
		if args[0] == "uninstall" {
			return hostRemoveSystemNode(ctx, args[1], kctx, false, false, stdin, out)
		}
		return hostInstallControlPlane(ctx, args[1], o, stdin, out)
	case "confirm-off":
		return hostConfirmOff(ctx, args[1:], stdin, out)
	case "remove":
		if len(args) < 2 {
			return errors.New("host remove NAME [--confirm-off] [--cluster NAME]")
		}
		name, kctx, confirmOff := args[1], "", false
		for i := 2; i < len(args); i++ {
			switch args[i] {
			case "--confirm-off":
				confirmOff = true
			case "--cluster":
				if i+1 >= len(args) {
					return errors.New("--cluster needs a value")
				}
				i++
				kctx = args[i]
			default:
				return fmt.Errorf("unknown flag %s", args[i])
			}
		}
		return hostRemoveSystemNode(ctx, name, kctx, true, confirmOff, stdin, out)
	case "reconnect":
		return hostReconnect(ctx, args[1:], stdin, out)
	case "trust-control-plane":
		return trustControlPlane(ctx, args[1:], stdin, out)
	case "kept":
		return hostKept(ctx, args[1:], stdin, out)
	case "addresses":
		return hostAddresses(ctx, args[1:], out)
	case "ssh":
		return hostSSH(ctx, args[1:], out)
	case "sync":
		return hostSync(ctx, args[1:], out)
	case "label":
		return hostLabel(ctx, args[1:], out)
	case "list":
		kctx := ""
		if len(args) == 3 && args[1] == "--cluster" {
			kctx = args[2]
		}
		return hostList(ctx, kctx, out)
	case "drain", "uncordon":
		if len(args) < 2 {
			return fmt.Errorf("host %s needs NAME", args[0])
		}
		kctx := ""
		if len(args) == 4 && args[2] == "--cluster" {
			kctx = args[3]
		}
		return hostDrain(ctx, args[1], kctx, args[0] == "uncordon", out)
	}
	return fmt.Errorf("unknown host command %q", args[0])
}

// DrainPlan splits the silos on a host into the ones drain moves off (onHostLoss: Recreate: a
// fresh instance elsewhere) and the ones that stay (Wait: pinned to it by their local disk). Pure.
//
// A silo in a handoff (moving here from another host that hasn't let go: moves.HandingOff) is in
// neither (K-070): rewriting its movingFrom would lose the source, and the next host wouldn't wait
// for it. DrainHandoffs lists them.
func DrainPlan(host string, silos []*v1.Silo) (move, stay []*v1.Silo) {
	for _, s := range silos {
		if s.Status.Host != host || s.DeletionTimestamp != nil || moves.HandingOff(s.Status) {
			continue
		}
		if s.Policy() == v1.OnHostLossRecreate {
			move = append(move, s)
		} else {
			stay = append(stay, s)
		}
	}
	return move, stay
}

// DrainHandoffs are the silos on host that drain leaves alone because a handoff to it is under way
// (K-070). Pure.
func DrainHandoffs(host string, silos []*v1.Silo) []*v1.Silo {
	var out []*v1.Silo
	for _, s := range silos {
		if s.Status.Host == host && s.DeletionTimestamp == nil && moves.HandingOff(s.Status) {
			out = append(out, s)
		}
	}
	return out
}

// hostDrain cordons a host and moves off what can move. uncordon undoes the cordon.
// DrainStatus is the status kvoadm host drain writes for a silo it moves off host: placed
// afresh, and handed off as kvo move does (movingFrom: host). The host it lands on may start it
// only once host has stopped it and let go (its agent clears movingFrom), so it never runs
// twice. Pure.
func DrainStatus(s *v1.Silo, host string, now time.Time) v1.SiloStatus {
	st := s.Status
	st.Conditions = slices.Clone(st.Conditions)
	st.Host, st.Phase, st.SiloIP, st.SiloIPv6, st.Init = "", "Pending", "", "", nil
	st.MovingFrom = host
	meta.SetCondition(&st.Conditions, meta.Condition{Type: "Ready", Status: meta.ConditionFalse, Reason: "Drained",
		Message: "moved off " + host + " by kvoadm host drain: a fresh instance from its image (onHostLoss: Recreate)", ObservedGeneration: s.Generation}, now)
	return st
}

func hostDrain(ctx context.Context, name, kctx string, uncordon bool, out io.Writer) error {
	say := func(f string, a ...any) { _, _ = fmt.Fprintf(out, "→ "+f+"\n", a...) }
	c, _, err := adminClient(ctx, kctx)
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		var h v1.Host
		if err := c.Get(ctx, "Host", "", name, &h); err != nil {
			return err
		}
		h.Spec.Unschedulable = !uncordon
		err := c.Update(ctx, &h)
		if err == nil {
			break
		}
		if !client.IsConflict(err) || attempt > 5 {
			return err
		}
	}
	if uncordon {
		say("%s is schedulable again", name)
		return nil
	}
	say("%s is cordoned: no new silos land on it", name)
	l, err := c.List(ctx, "Silo", "")
	if err != nil {
		return err
	}
	var silos []*v1.Silo
	for _, raw := range l.Items {
		obj, _, err := v1.Decode(raw)
		if err != nil {
			return err
		}
		silos = append(silos, obj.(*v1.Silo))
	}
	move, stay := DrainPlan(name, silos)
	now := time.Now().UTC().Truncate(time.Second)
	later := func(s *v1.Silo, from string) {
		say("%s/%s: a move from %s is under way: left as it is; drain again once it has landed", s.Namespace, s.Name, from)
	}
	for _, s := range DrainHandoffs(name, silos) {
		later(s, s.Status.MovingFrom)
	}
	for _, s := range move {
		// Read afresh and written at that version, refused while a handoff is under way (K-070):
		// one that began after the list is left alone, never overwritten.
		_, err := c.StartHandoff(ctx, s, func(cur *v1.Silo) (v1.SiloStatus, error) {
			if cur.Status.Host != name {
				return v1.SiloStatus{}, fmt.Errorf("placed on %q now, not on %s", cur.Status.Host, name)
			}
			return DrainStatus(cur, name, now), nil
		})
		if errors.Is(err, client.ErrHandoffUnderWay) {
			var cur v1.Silo
			_ = c.Get(ctx, "Silo", s.Namespace, s.Name, &cur)
			later(s, cur.Status.MovingFrom)
			continue
		}
		if err != nil {
			return fmt.Errorf("move %s/%s: %w", s.Namespace, s.Name, err)
		}
		say("%s/%s: recreated elsewhere (onHostLoss: Recreate)", s.Namespace, s.Name)
	}
	for _, s := range stay {
		say("%s/%s stays: onHostLoss %s pins it to %s (its disk is local). Delete it, or change its policy, to empty the host", s.Namespace, s.Name, s.Policy(), name)
	}
	if len(stay) == 0 {
		say("%s is empty of silos once the moved ones are gone", name)
	}
	return nil
}
