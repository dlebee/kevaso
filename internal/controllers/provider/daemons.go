package provider

import (
	"context"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/internal/plugins"
)

// HostDaemons keeps, for each Provider, what the leader knows of its HostDaemons (one per side per
// host, which the hosts write): it marks active the controller side the registry uses (the other
// copies are standbys), and writes the Provider's summary (how many of each side run, and the
// active host). It deletes a HostDaemon whose Provider or Host is gone: what made it isn't there
// to.
type HostDaemons struct {
	Client    *client.Client
	Providers *informer.Informer
	Daemons   *informer.Informer
	Hosts     *informer.Informer
	Plugins   *plugins.Registry
	// Host is this control plane's host: a controller side placed on system nodes is reached on
	// this host's own socket.
	Host string
}

// Name implements engine.Controller.
func (c *HostDaemons) Name() string { return "provider-daemons" }

// Kind implements engine.Controller.
func (c *HostDaemons) Kind() string { return "Provider" }

// Reconcile implements engine.Controller.
func (c *HostDaemons) Reconcile(ctx context.Context, k engine.Key) (engine.Result, error) {
	var mine []*v1.HostDaemon
	for _, o := range c.Daemons.List() {
		if hd, ok := o.(*v1.HostDaemon); ok && hd.Spec.Provider == k.Name {
			mine = append(mine, hd)
		}
	}
	o, ok := c.Providers.Get("", k.Name)
	if !ok {
		for _, hd := range mine { // its Provider is deleted: so are they
			if err := c.Client.Delete(ctx, "HostDaemon", "", hd.Name); err != nil && !client.IsNotFound(err) {
				return engine.Result{}, err
			}
		}
		return engine.Result{}, nil
	}
	p := o.(*v1.Provider)
	active := c.activeHost(p.Name)
	var sum v1.ProviderStatus
	for _, hd := range mine {
		if !c.owned(p, hd) {
			if err := c.Client.Delete(ctx, "HostDaemon", "", hd.Name); err != nil && !client.IsNotFound(err) {
				return engine.Result{}, err
			}
			continue
		}
		count := &sum.Nodes
		if hd.Spec.Side == v1.SideController {
			count = &sum.Controllers
		}
		count.Total++
		running := hd.Status.State == v1.HostDaemonRunning
		if running {
			count.Running++
		}
		want := hd.Spec.Side == v1.SideController && hd.Spec.Host == active && running
		if want {
			sum.ActiveHost = hd.Spec.Host
		}
		if hd.Status.Active != want {
			next := *hd
			next.Status.Active = want
			if err := c.Client.UpdateStatus(ctx, &next); err != nil {
				return engine.Result{}, err // a host wrote meanwhile: the engine tries again
			}
		}
	}
	if p.Status.Nodes != sum.Nodes || p.Status.Controllers != sum.Controllers || p.Status.ActiveHost != sum.ActiveHost {
		next := *p
		next.Status.Nodes, next.Status.Controllers, next.Status.ActiveHost = sum.Nodes, sum.Controllers, sum.ActiveHost
		if err := c.Client.UpdateStatus(ctx, &next); err != nil {
			return engine.Result{}, err
		}
	}
	return engine.Result{}, nil
}

// owned reports whether hd still belongs: to this Provider (not one deleted and made again under
// the same name), on a host that still exists.
func (c *HostDaemons) owned(p *v1.Provider, hd *v1.HostDaemon) bool {
	uid := ""
	for _, r := range hd.OwnerReferences {
		if r.Kind == "Provider" && r.Name == p.Name {
			uid = r.UID
		}
	}
	if uid != p.UID {
		return false
	}
	if c.Hosts != nil && c.Hosts.Synced() {
		if _, ok := c.Hosts.Get("", hd.Spec.Host); !ok {
			return false
		}
	}
	return true
}

// activeHost is the host whose controller side of provider the registry uses, or "".
func (c *HostDaemons) activeHost(provider string) string {
	host, remote, ok := c.Plugins.ServedFrom(provider)
	switch {
	case !ok:
		return ""
	case remote:
		return host
	default:
		return c.Host
	}
}
