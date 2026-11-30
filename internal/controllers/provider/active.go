package provider

import (
	"context"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/internal/plugins"
)

// ActiveSides marks, in each Provider's status, the controller side the leader uses (active) and
// leaves the other copies standbys: the registry's choice, written where an admin (and a test)
// reads it. A host never sets it (the API refuses that); it keeps it as it read it.
type ActiveSides struct {
	Client    *client.Client
	Providers *informer.Informer
	Plugins   *plugins.Registry
	// Host is this control plane's host: a controller side placed on system nodes is reached on
	// this host's own socket.
	Host string
}

// Name implements engine.Controller.
func (c *ActiveSides) Name() string { return "provider-active" }

// Kind implements engine.Controller.
func (c *ActiveSides) Kind() string { return "Provider" }

// Reconcile implements engine.Controller.
func (c *ActiveSides) Reconcile(ctx context.Context, k engine.Key) (engine.Result, error) {
	o, ok := c.Providers.Get("", k.Name)
	if !ok {
		return engine.Result{}, nil
	}
	p := o.(*v1.Provider)
	if !markActive(p, c.activeHost(p.Name)) {
		return engine.Result{}, nil
	}
	if err := c.Client.UpdateStatus(ctx, p); err != nil {
		return engine.Result{}, err // a conflict: a host wrote meanwhile; the engine tries again
	}
	return engine.Result{}, nil
}

// activeHost is the host whose controller side of provider the registry uses, or "".
func (c *ActiveSides) activeHost(provider string) string {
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

// markActive sets Active on host's Registered controller entry only, and reports whether p's status
// changed.
func markActive(p *v1.Provider, host string) bool {
	changed := false
	for i := range p.Status.Hosts {
		h := &p.Status.Hosts[i]
		want := host != "" && h.Host == host && h.Side == v1.SideController && h.Phase == v1.ProviderRegistered
		if h.Active != want {
			h.Active, changed = want, true
		}
	}
	return changed
}
