package worker

import (
	"context"
	"sort"
	"sync"

	"kevaso.com/core/internal/plugins"
	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/kai"
)

// announcer tells the providers' node sides that announce (KAI's Announcer: BGP, say) which shared
// addresses this host now has on lo, and which it let go. An address one of them didn't take is
// asked again at the next sync; one of a provider that registers later is announced to it then.
type announcer struct {
	nodes *plugins.Registry
	log   func(string, ...any)

	mu   sync.Mutex
	told map[string]map[string]bool // provider → the addresses it has announced
}

// sync announces want (the addresses on lo) to every announcing node side, and withdraws the rest.
func (a *announcer) sync(ctx context.Context, want []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.told == nil {
		a.told = map[string]map[string]bool{}
	}
	wanted := map[string]bool{}
	for _, w := range want {
		wanted[w] = true
	}
	live := map[string]bool{}
	for _, p := range a.nodes.All() {
		if !p.Info.Serves(driver.KAINode) {
			continue
		}
		name := p.Info.Name
		live[name] = true
		told := a.told[name]
		if told == nil {
			told = map[string]bool{}
			a.told[name] = told
		}
		for _, addr := range sorted(wanted) {
			if told[addr] {
				continue
			}
			if err := p.Conn.Announce(ctx, kai.Announcement{Address: addr}); err != nil {
				a.log("provider %s: announcing %s: %v (asked again)", name, addr, err)
				continue
			}
			told[addr] = true
		}
		for _, addr := range sorted(told) {
			if wanted[addr] {
				continue
			}
			if err := p.Conn.Withdraw(ctx, kai.Announcement{Address: addr}); err != nil {
				a.log("provider %s: withdrawing %s: %v (asked again)", name, addr, err)
				continue
			}
			delete(told, addr)
		}
	}
	for name := range a.told {
		if !live[name] {
			delete(a.told, name) // gone: announced again, all of them, if it comes back
		}
	}
}

func sorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
