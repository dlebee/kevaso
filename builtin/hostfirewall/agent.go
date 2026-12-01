package hostfirewall

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// Condition is the Host condition the agent keeps: True Applied, False Conflict (UFW or firewalld
// active), False Failed (nft refused it), False Off (turned off for this host).
const Condition = "HostFirewall"

// On says whether the firewall is on for a host: always, for now. It is the one switch: the
// per-host setting that turns it off (its name and place are still to be decided) is read here,
// and nothing else needs to change.
func On(_ *v1.Host) bool { return true }

// KeptFile is where the agent keeps the rules d last loaded, in its data folder
// ("hostfirewall.nftables"): a start loads them before it hears from the control plane, so a host
// that reboots while cut off is not left open.
func KeptFile(d Driver) string { return "hostfirewall." + d.Name() }

// SpecFor is self's firewall, from every Host: SSH (22 and the port self's SSH annotation says),
// the mesh port from the other hosts' addresses (from anywhere when one is behind NAT), the API and
// etcd's peer port on a system node (etcd's from the other system nodes). Pure.
func SpecFor(self *v1.Host, hosts []*v1.Host) Spec {
	s := Spec{SSHPorts: []int{SSHPort}, MeshPorts: []int{meshPort(self)}}
	if p := v1.SSHPort(self); p > 0 {
		s.SSHPorts = append(s.SSHPorts, p)
	}
	cp := self.Spec.Components.ControlPlane
	s.SystemNode = cp != nil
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
type Agent struct {
	Client   *client.Client
	HostName string
	DataDir  string // where KeptFile is kept ("": nowhere)
	Log      func(string, ...any)
	// Driver is the kind of firewall the host gets (hostfirewall/nftables).
	Driver Driver
	// Off: the firewall is turned off for this host: the driver removes it and nothing is loaded.
	Off func(self *v1.Host) bool
}

// Run runs until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	if a.Driver == nil {
		return errors.New("no driver")
	}
	if a.Log == nil {
		a.Log = func(string, ...any) {}
	}
	if a.DataDir != "" { // what was last applied, before anything is heard
		if b, err := os.ReadFile(filepath.Join(a.DataDir, KeptFile(a.Driver))); err == nil && len(b) > 0 {
			if err := a.Driver.Load(ctx, string(b)); err != nil {
				a.Log("hostfirewall: the last rules again: %v", err)
			}
		}
	}
	hosts := informer.New(a.Client, "Host")
	changed := make(chan struct{}, 1)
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
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	var last string
	for {
		var hs []*v1.Host
		var self *v1.Host
		for _, o := range hosts.List() {
			h := o.(*v1.Host)
			hs = append(hs, h)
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
			if err := a.report(ctx, status, reason, msg); err != nil && ctx.Err() == nil {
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
	if !On(self) || (a.Off != nil && a.Off(self)) {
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
