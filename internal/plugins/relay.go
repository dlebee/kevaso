package plugins

import (
	"context"
	"net"
	"sync"
)

// Relays keeps the leader's connections to controller sides placed on workers, one per host and
// provider, made through dial (the worker's tunnel) and closed when the side is no longer listed.
type Relays struct {
	Dial func(ctx context.Context, host, provider string) (net.Conn, error)
	// Placed lists the controller sides on workers: provider → the hosts that run it.
	Placed func() map[string][]string

	mu    sync.Mutex
	conns map[string]Conn
}

// Remote lists them for a Registry (Registry.Remote).
func (r *Relays) Remote() []Remote {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.conns == nil {
		r.conns = map[string]Conn{}
	}
	seen := map[string]bool{}
	var out []Remote
	for provider, hosts := range r.Placed() {
		for _, host := range hosts {
			k := host + "/" + provider
			seen[k] = true
			c, ok := r.conns[k]
			if !ok {
				host, provider := host, provider
				c = DialThrough("relay:"+k, func(ctx context.Context) (net.Conn, error) { return r.Dial(ctx, host, provider) })
				r.conns[k] = c
			}
			out = append(out, Remote{Provider: provider, Host: host, Conn: c})
		}
	}
	for k, c := range r.conns {
		if !seen[k] {
			closeConn(c)
			delete(r.conns, k)
		}
	}
	return out
}
