// Package provider holds the control plane's controllers for provider plugins (design §12): which
// hosts are a plugin's own machines, load balancers from a plugin's class, volumes from a plugin's
// storage class, and DNS records for Ingress host names. The plugins hold the cloud token and call
// the cloud's API; these controllers decide when, and keep the API's objects saying what is where.
//
// Volumes carry a finalizer on the silo (kevaso.com/volumes), so deleting the silo deletes them
// first. A load balancer is its service's (networking v2, Balancers): keyed by the service, with a
// finalizer on its silo or Service, so it goes with them. Provider IPs are the IP controller's.
package provider

import (
	"context"
	"errors"
	"sync"
	"time"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/plugins"
	"kevaso.com/core/internal/providers"
	"kevaso.com/core/internal/scheduler"
)

// FinalizerVolumes holds a silo until its plugin volumes are deleted.
const FinalizerVolumes = "kevaso.com/volumes"

// Classes are the registered plugins' load-balancer classes, for the scheduler (storage classes are
// StorageClass objects: ClassSet.Scheduler).
func Classes(r *plugins.Registry) map[string]scheduler.Class {
	out := map[string]scheduler.Class{}
	for _, p := range r.All() {
		for _, c := range p.Info.LoadBalancers {
			out[c.Name] = scheduler.Class{Plugin: p.Info.Name, OwnHostsOnly: c.OwnHostsOnly, NodePorts: c.NodePorts,
				Reserve: c.Reserve, Follows: c.Follows, SendsFrom: c.SendsFrom, Exclusive: c.Exclusive}
		}
	}
	return out
}

// asked remembers a call to a plugin: what it was asked, and when.
type asked struct {
	key string
	at  time.Time
	st  *providers.LoadBalancerStatus // a balancer's answer, for one not asked again
}

// fresh reports whether key was asked less than every ago (and remembers it was, if not).
func remember(mu *sync.Mutex, m *map[string]asked, id, key string, every time.Duration) bool {
	mu.Lock()
	defer mu.Unlock()
	if *m == nil {
		*m = map[string]asked{}
	}
	if a, ok := (*m)[id]; ok && a.key == key && time.Since(a.at) < every {
		return true
	}
	return false
}

func record(mu *sync.Mutex, m *map[string]asked, id, key string) {
	mu.Lock()
	defer mu.Unlock()
	if *m == nil {
		*m = map[string]asked{}
	}
	(*m)[id] = asked{key: key, at: time.Now()}
}

// info is a host as a request names it.
func info(name string, p *v1.HostProvider) providers.HostInfo {
	return providers.HostInfo{Name: name, ID: p.ID, Region: p.Region, PrivateAddress: p.PrivateAddress}
}

// ── Shared helpers ───────────────────────────────────────────────────────────

// updateSiloStatus applies mutate to the latest copy of s (retrying conflicts); only its status
// is written.
func updateSiloStatus(ctx context.Context, c *client.Client, s *v1.Silo, mutate func(*v1.Silo)) error {
	for attempt := 0; attempt < 5; attempt++ {
		var cur v1.Silo
		if err := c.Get(ctx, "Silo", s.Namespace, s.Name, &cur); err != nil {
			return err
		}
		if cur.UID != s.UID {
			return nil
		}
		before := statusKey(cur.Status)
		mutate(&cur)
		if statusKey(cur.Status) == before {
			return nil
		}
		err := c.UpdateStatus(ctx, &cur)
		if client.IsConflict(err) {
			continue
		}
		return err
	}
	return errors.New("status kept changing; will retry")
}

// setFinalizers removes one finalizer and/or adds one on the latest copy of s.
func setFinalizers(ctx context.Context, c *client.Client, s *v1.Silo, remove, add string) error {
	for attempt := 0; attempt < 5; attempt++ {
		var cur v1.Silo
		if err := c.Get(ctx, "Silo", s.Namespace, s.Name, &cur); err != nil {
			if client.IsNotFound(err) {
				return nil
			}
			return err
		}
		if cur.UID != s.UID {
			return nil
		}
		var fs []string
		has := false
		for _, f := range cur.Finalizers {
			if f == remove {
				continue
			}
			has = has || f == add
			fs = append(fs, f)
		}
		if add != "" && !has {
			if cur.DeletionTimestamp != nil {
				return nil // being deleted: no new finalizers
			}
			fs = append(fs, add)
		}
		if len(fs) == len(cur.Finalizers) && (add == "" || has) {
			return nil
		}
		cur.Finalizers = fs
		err := c.Update(ctx, &cur)
		if client.IsConflict(err) {
			continue
		}
		if client.IsNotFound(err) {
			return nil
		}
		return err
	}
	return errors.New("silo kept changing; will retry")
}
