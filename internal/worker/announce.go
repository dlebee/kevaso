package worker

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"kevaso.com/core/api/informer"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/drivers/bgp"
)

// Announce is this worker's built-in address announcer (ADR 0013): it runs the BGP announcer for
// the one BGPPeering that selects this Host (by its labels, kevaso.com/ ones included), restarts it
// when that peering changes, and stops it when none does. Two that select it: none runs, and the
// worker says so (it can't tell which is meant).
type Announce struct {
	HostName string
	Peerings *informer.Informer // BGPPeering
	Hosts    *informer.Informer // Host
	Log      func(string, ...any)
	// Run announces for a peering until ctx ends (default: bgp.Announcer).
	Run   func(ctx context.Context, spec v1.BGPPeeringSpec) error
	Every time.Duration // how often it looks again with nothing changed (default 15s)

	mu      sync.Mutex
	running string // the peering's name and spec it runs for ("": none)
	why     string
	stop    context.CancelFunc
	done    chan struct{}
}

func (a *Announce) logf(f string, args ...any) {
	if a.Log != nil {
		a.Log(f, args...)
	}
}

// Status is the peering it announces for ("": none) and, when it can't, why.
func (a *Announce) Status() (peering, why string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	name, _, _ := strings.Cut(a.running, "\x00")
	return name, a.why
}

// Run follows the peerings until ctx ends. The informers must be running.
func (a *Announce) RunLoop(ctx context.Context) {
	wake := make(chan struct{}, 1)
	poke := func(informer.Key) {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	a.Peerings.AddHandler(poke)
	a.Hosts.AddHandler(poke)
	every := a.Every
	if every <= 0 {
		every = 15 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	defer a.set(ctx, nil, "")
	for {
		a.Sync(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-wake:
		}
	}
}

// Sync looks once.
func (a *Announce) Sync(ctx context.Context) {
	o, ok := a.Hosts.Get("", a.HostName)
	if !ok {
		return
	}
	labels := v1.HostLabels(o.(*v1.Host))
	var match []*v1.BGPPeering
	for _, x := range a.Peerings.List() {
		if p := x.(*v1.BGPPeering); p.DeletionTimestamp == nil && p.Selects(labels) {
			match = append(match, p)
		}
	}
	sort.Slice(match, func(i, j int) bool { return match[i].Name < match[j].Name })
	switch len(match) {
	case 0:
		a.set(ctx, nil, "")
	case 1:
		a.set(ctx, match[0], "")
	default:
		names := make([]string, len(match))
		for i, p := range match {
			names[i] = p.Name
		}
		a.set(ctx, nil, "BGPPeerings "+strings.Join(names, ", ")+" all select this host: it announces for none until one does")
	}
}

func (a *Announce) set(ctx context.Context, p *v1.BGPPeering, why string) {
	key := ""
	if p != nil {
		b, _ := json.Marshal(p.Spec)
		key = p.Name + "\x00" + string(b)
	}
	a.mu.Lock()
	if why != a.why && why != "" {
		a.logf("address announcer: %s", why)
	}
	a.why = why
	if key == a.running {
		a.mu.Unlock()
		return
	}
	stop, done := a.stop, a.done
	a.running, a.stop, a.done = "", nil, nil
	a.mu.Unlock()
	if stop != nil {
		stop()
		<-done // its sessions close: every route is withdrawn
	}
	if p == nil {
		return
	}
	run := a.Run
	if run == nil {
		run = func(ctx context.Context, spec v1.BGPPeeringSpec) error {
			return (&bgp.Announcer{Spec: spec, Log: a.Log}).Run(ctx)
		}
	}
	rctx, cancel := context.WithCancel(ctx)
	ch := make(chan struct{})
	a.mu.Lock()
	a.running, a.stop, a.done = key, cancel, ch
	a.mu.Unlock()
	name, spec := p.Name, p.Spec
	a.logf("address announcer: announcing for BGPPeering %s (%d peers)", name, len(spec.Peers))
	go func() {
		defer close(ch)
		for rctx.Err() == nil {
			if err := run(rctx, spec); err != nil && rctx.Err() == nil {
				a.logf("address announcer for %s: %v (again in 10s)", name, err)
				select {
				case <-rctx.Done():
				case <-time.After(10 * time.Second):
				}
			}
		}
	}()
}
