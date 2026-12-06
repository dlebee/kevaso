package hostfirewall

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// Condition is the Host condition the agent keeps: True Applied, False Conflict (another firewall
// active), False Failed (the driver refused it), False Off (turned off for this host).
const Condition = v1.ConditionHostFirewall

// On says whether the firewall is on for a host: the one switch. The Host's spec.firewall: off
// turns it off (kvoadm's --firewall=off sets it); absent, it is on.
func On(h *v1.Host) bool { return h.FirewallIsOn() }

// KeptFile is where the agent keeps the rules d last loaded, in its data folder
// ("hostfirewall.nftables"): a start loads them before it hears from the control plane, so a host
// that reboots while cut off is not left open.
func KeptFile(d Driver) string { return "hostfirewall." + d.Name() }

// Track is the firewall's first step, at kevasod's start before it dials anything or opens its
// store: the rules last kept (KeptFile), or, with none, an Open table that drops nothing but makes
// the kernel track every connection from its first packet. Without it, the rules applied once the
// Hosts are known would meet connections made in the meantime (a joining etcd member's to its
// peers) mid-stream: their replies would read as new connections and be dropped until the
// connection is made again. A host turned off loses the table on the agent's first pass.
func Track(ctx context.Context, d Driver, dataDir string, log func(string, ...any)) {
	if dataDir != "" {
		if b, err := os.ReadFile(filepath.Join(dataDir, KeptFile(d))); err == nil && len(b) > 0 {
			if err := d.Load(ctx, string(b)); err == nil {
				return
			} else if log != nil {
				log("hostfirewall: the last rules again: %v", err)
			}
		}
	}
	rules, err := d.Render(Spec{Open: true, SSHPorts: []int{SSHPort}})
	if err == nil {
		err = d.Load(ctx, rules)
	}
	if err != nil && log != nil {
		log("hostfirewall: tracking connections from the start: %v", err)
	}
}

// SpecFor is self's firewall, from every Host: SSH (22 and the port self's SSH annotation says),
// the mesh port from the other hosts' addresses (from anywhere when one is behind NAT), the API and
// etcd's peer port on a system node (etcd's from the other system nodes), DNS on the addresses
// self's spec.network.dns turns on. Pure.
func SpecFor(self *v1.Host, hosts []*v1.Host) Spec {
	s := Spec{SSHPorts: []int{SSHPort}, MeshPorts: []int{meshPort(self)}}
	if p := v1.SSHPort(self); p > 0 {
		s.SSHPorts = append(s.SSHPorts, p)
	}
	cp := self.Spec.Components.ControlPlane
	s.SystemNode = cp != nil
	if f := self.Spec.Firewall; f != nil { // the operator's: openings from given sources, and trusted interfaces
		for _, a := range f.Allow {
			if p, err := a.Parse(); err == nil { // admission refuses the rest
				s.Allow = append(s.Allow, Allow{Ports: p.Ports, Protocol: p.Protocol, From: p.From})
			}
		}
		for _, n := range f.Trust {
			if v1.ValidInterfaceName(n) {
				if s.Inside == nil {
					s.Inside = slices.Clone(DefaultInside)
				}
				s.Inside = append(s.Inside, n)
			}
		}
	}
	for _, n := range self.Spec.Network.DNS { // where the worker's DNS listens for outside askers (worker.DNSListeners)
		if a, err := netip.ParseAddr(self.IPOn(n)); err == nil && a.IsGlobalUnicast() {
			s.DNSAddrs = append(s.DNSAddrs, a)
		}
	}
	for _, h := range hosts {
		if h.Name == self.Name || h.DeletionTimestamp != nil {
			continue
		}
		addrs := hostAddrs(h)
		s.MeshPeers = append(s.MeshPeers, addrs...)
		if h.Spec.Network.BehindNAT { // its address is no Host's: see natPeers to narrow this
			s.AnyMeshPeer = natPeers(h, s.AnyMeshPeer)
		}
		if s.SystemNode && h.Spec.Components.ControlPlane != nil {
			s.EtcdPeers = append(s.EtcdPeers, addrs...)
			if u, err := url.Parse(h.Annotations[etcdPeerURL]); err == nil && u.Hostname() != "" {
				if a, err := netip.ParseAddr(u.Hostname()); err == nil {
					s.EtcdPeers = append(s.EtcdPeers, a)
				}
			}
		}
	}
	return s
}

// natPeers is what a host behind NAT does to the mesh port's sources: open it to all (the NAT's
// public address is on no Host). The one place to change that, e.g. to the address the control
// plane saw it come from once that is recorded.
func natPeers(_ *v1.Host, _ bool) bool { return true }

// etcdPeerURL is internal/etcd's AnnotationPeerURL (a member's peer URL other than its reach
// address's).
const etcdPeerURL = "kevaso.com/etcd-peer-url"

func meshPort(h *v1.Host) int {
	if h.Spec.Network.ListenPort > 0 {
		return h.Spec.Network.ListenPort
	}
	return MeshPort
}

// hostAddrs are the addresses a host's packets may come from: every one its spec names.
func hostAddrs(h *v1.Host) []netip.Addr {
	var out []netip.Addr
	for _, s := range []string{h.Internal(), h.External(), h.ExternalIPv6(), h.Reach()} {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// Agent keeps one host's firewall: applied whenever a Host changes (and every 30s, to repair
// drift), said in the host's HostFirewall condition.
//
// It reads the Hosts through Client (an informer), or, on a host with no API (a db-only system
// node), through Hosts every Poll, saying how it went through Report.
type Agent struct {
	Client *client.Client
	// Hosts and Report stand in for Client on a host with no API: the Hosts as its own store has
	// them, and the HostFirewall condition written there.
	Hosts  func(context.Context) ([]*v1.Host, error)
	Report func(ctx context.Context, status meta.ConditionStatus, reason, msg string) error
	Poll   time.Duration // how often Hosts is read (default 10s)

	HostName string
	DataDir  string // where KeptFile is kept ("": nowhere)
	Log      func(string, ...any)
	// Driver is the kind of firewall the host gets (hostfirewall/nftables).
	Driver Driver
	// Tracked: the caller ran Track at its start already (Run does it otherwise).
	Tracked bool
}

// Run runs until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	if a.Driver == nil {
		return errors.New("no driver")
	}
	if a.Log == nil {
		a.Log = func(string, ...any) {}
	}
	if !a.Tracked { // what was last applied (or tracking only), before anything is heard
		Track(ctx, a.Driver, a.DataDir, a.Log)
	}
	list, report := a.Hosts, a.Report
	var changed chan struct{}
	every := 30 * time.Second
	switch {
	case a.Client != nil:
		hosts := informer.New(a.Client, "Host")
		changed = make(chan struct{}, 1)
		hosts.AddHandler(func(informer.Key) {
			select {
			case changed <- struct{}{}:
			default:
			}
		})
		go hosts.Run(ctx)
		if !hosts.WaitSynced(ctx) {
			return ctx.Err()
		}
		list = func(context.Context) ([]*v1.Host, error) {
			var hs []*v1.Host
			for _, o := range hosts.List() {
				hs = append(hs, o.(*v1.Host))
			}
			return hs, nil
		}
		report = a.report
	case a.Hosts != nil && a.Report != nil:
		if every = a.Poll; every <= 0 {
			every = 10 * time.Second
		}
	default:
		return errors.New("no Client, and no Hosts and Report")
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	var last string
	for {
		hs, err := list(ctx)
		if err != nil && ctx.Err() == nil {
			a.Log("hostfirewall: the hosts: %v", err)
		}
		var self *v1.Host
		for _, h := range hs {
			if h.Name == a.HostName {
				self = h
			}
		}
		if self != nil {
			status, reason, msg := a.keep(ctx, self, hs)
			if msg != last {
				a.Log("hostfirewall: %s", msg)
				last = msg
			}
			if err := report(ctx, status, reason, msg); err != nil && ctx.Err() == nil {
				a.Log("hostfirewall: condition: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		case <-tick.C:
		}
	}
}

// keep applies (or removes) the firewall, and says how it went.
func (a *Agent) keep(ctx context.Context, self *v1.Host, hosts []*v1.Host) (meta.ConditionStatus, string, string) {
	if !On(self) {
		if err := a.Driver.Remove(ctx); err != nil {
			return meta.ConditionFalse, "Failed", "turned off for this host, and removing it failed: " + err.Error()
		}
		a.forget()
		return meta.ConditionFalse, "Off", "turned off for this host"
	}
	if why, err := a.Driver.Conflicts(ctx); err != nil {
		return meta.ConditionFalse, "Failed", "checking for a firewall it would fight: " + err.Error()
	} else if why != "" {
		return meta.ConditionFalse, "Conflict", why
	}
	rules, err := a.Driver.Render(SpecFor(self, hosts))
	if err == nil {
		err = a.Driver.Load(ctx, rules)
	}
	if err != nil {
		return meta.ConditionFalse, "Failed", err.Error()
	}
	if a.DataDir != "" {
		p := filepath.Join(a.DataDir, KeptFile(a.Driver))
		if err := os.WriteFile(p+".tmp", []byte(rules), 0o600); err == nil {
			_ = os.Rename(p+".tmp", p)
		}
	}
	return meta.ConditionTrue, "Applied", "input dropped unless allowed (SSH, the mesh from the cluster's hosts" + apiNote(self) + ", replies, inside interfaces)"
}

func apiNote(self *v1.Host) string {
	if self.Spec.Components.ControlPlane == nil {
		return ""
	}
	return ", the API and etcd's peers"
}

// forget removes the kept rules, so a start of a host turned off applies nothing.
func (a *Agent) forget() {
	if a.DataDir != "" {
		_ = os.Remove(filepath.Join(a.DataDir, KeptFile(a.Driver)))
	}
}

// report sets the host's HostFirewall condition when it changed.
func (a *Agent) report(ctx context.Context, status meta.ConditionStatus, reason, msg string) error {
	for range 5 {
		var h v1.Host
		if err := a.Client.Get(ctx, "Host", "", a.HostName, &h); err != nil {
			return err
		}
		if c := meta.FindCondition(h.Status.Conditions, Condition); c != nil && c.Status == status && c.Reason == reason && c.Message == msg {
			return nil
		}
		meta.SetCondition(&h.Status.Conditions, meta.Condition{Type: Condition, Status: status, Reason: reason, Message: msg}, time.Now().UTC())
		err := a.Client.UpdateStatus(ctx, &h)
		if !client.IsConflict(err) {
			return err
		}
	}
	return errors.New("host kept changing")
}
