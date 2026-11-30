package worker

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"kevaso.com/core/internal/plugins"
	"kevaso.com/core/sdk/kai"
)

// bgp is a node side that announces (KAI's Announcer), failing while fail is set.
type bgp struct {
	mu   sync.Mutex
	log  []string
	fail bool
}

func (b *bgp) Announce(_ context.Context, a kai.Announcement) error { return b.add("+" + a.Address) }
func (b *bgp) Withdraw(_ context.Context, a kai.Announcement) error { return b.add("-" + a.Address) }
func (b *bgp) add(s string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fail {
		return errors.New("no session")
	}
	b.log = append(b.log, s)
	return nil
}

func (b *bgp) calls() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Join(b.log, " ")
}

// The addresses put on lo are announced once each and withdrawn when they go; one the node side
// didn't take is asked again at the next sync.
func TestAnnouncerTellsTheNodeSides(t *testing.T) {
	ctx := context.Background()
	b := &bgp{}
	r := &plugins.Registry{}
	if err := r.Add(ctx, plugins.Local("bgp", "1.0.0", b)); err != nil {
		t.Fatal(err)
	}
	a := &announcer{nodes: r, log: t.Logf}
	a.sync(ctx, []string{"203.0.113.10", "203.0.113.11"})
	a.sync(ctx, []string{"203.0.113.10", "203.0.113.11"})
	if got := b.calls(); got != "+203.0.113.10 +203.0.113.11" {
		t.Fatalf("calls %q", got)
	}
	b.fail = true
	a.sync(ctx, []string{"203.0.113.10", "203.0.113.12"})
	b.fail = false
	a.sync(ctx, []string{"203.0.113.10", "203.0.113.12"})
	if got := b.calls(); got != "+203.0.113.10 +203.0.113.11 +203.0.113.12 -203.0.113.11" {
		t.Fatalf("calls %q", got)
	}
}
