package provider

import (
	"context"
	"slices"
	"sort"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/plugins"
)

// ProviderDNS writes, on each Provider, the DNS names its registered side serves (status.dns), so
// the API refuses deleting a Provider an IngressClass publishes through: only the registry knows
// which provider serves a DNS name.
type ProviderDNS struct {
	Client    *client.Client
	Providers *informer.Informer
	Plugins   *plugins.Registry
	Every     time.Duration // default 30s
	Log       func(string, ...any)
}

// Run syncs at once, whenever a Provider changes or a side comes or goes (Kick), and every Every.
func (d *ProviderDNS) Run(ctx context.Context, kick <-chan struct{}) {
	every := d.Every
	if every <= 0 {
		every = 30 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if d.Providers.Synced() {
			d.Sync(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-kick:
		}
	}
}

// Sync writes every Provider's status.dns that differs from what its side serves (a side not
// registered here keeps what was written: it may be held, K-040, or registering).
func (d *ProviderDNS) Sync(ctx context.Context) {
	for _, o := range d.Providers.List() {
		p, ok := o.(*v1.Provider)
		if !ok {
			continue
		}
		side, ok := d.Plugins.Provider(p.Name)
		if !ok {
			continue
		}
		want := append([]string(nil), side.Info.DNS...)
		sort.Strings(want)
		if slices.Equal(want, p.Status.DNS) {
			continue
		}
		for attempt := 0; attempt < 3; attempt++ {
			var fresh v1.Provider
			if err := d.Client.Get(ctx, "Provider", "", p.Name, &fresh); err != nil {
				break
			}
			fresh.Status.DNS = want
			err := d.Client.UpdateStatus(ctx, &fresh)
			if err == nil || !client.IsConflict(err) {
				if err != nil && d.Log != nil {
					d.Log("provider %s: status.dns: %v", p.Name, err)
				}
				break
			}
		}
	}
}
