package plugins

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/drivertest"
	"kevaso.com/core/sdk/klbi"
	"kevaso.com/core/sdk/ksi"
	"kevaso.com/core/sdk/provider"
)

// named is a fake provider under another name, serving what it is told.
type named struct {
	*drivertest.Fake
	name    string
	storage []ksi.Class
	lbs     []klbi.Class
	dns     []string
}

func (n *named) StorageClasses(context.Context) ([]ksi.Class, error) { return n.storage, nil }
func (n *named) DNSProviders(context.Context) ([]string, error)      { return n.dns, nil }
func (n *named) LoadBalancerInfo(context.Context) (klbi.Info, error) {
	return klbi.Info{Classes: n.lbs, Networking: &klbi.Networking{}}, nil
}

// serveNamed serves p at sock until the test ends.
func serveNamed(t *testing.T, sock string, p *named) { serveSide(t, sock, p.name, p) }

// serveSide serves impl as a side of provider name at sock until the test ends.
func serveSide(t *testing.T, sock, name string, impl any) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = driver.Serve(ctx, sock, provider.Side(name, "1.0.0", impl)) }()
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(func() { cancel(); <-done })
}

// K-042: two providers could serve one class or one DNS name, and the first in name order silently
// got every call (a DNS-only provider listing another's storage class received its deletes); a
// socket reporting another provider's name replaced it. Now a side is refused when it claims what
// a registered provider serves, or a name that isn't its socket folder's (its Provider's name),
// with both named; the one already serving keeps serving.
func TestASecondProviderForAClassOrNameIsRefused(t *testing.T) {
	block := []ksi.Class{{Name: "acme-block"}}
	for _, tc := range []struct {
		name   string
		folder string // where the second is installed (its socket folder)
		second *named
		says   string
	}{
		{"storage driver", "aaa", &named{name: "aaa", storage: block}, "storage driver acme-block: provider acme serves it already"},
		{"load-balancer class named like a storage driver", "aaa", &named{name: "aaa", lbs: []klbi.Class{{Name: "acme-block"}}}, "load-balancer class acme-block: provider acme serves it already (a storage driver)"},
		{"dns name", "aaa", &named{name: "aaa", dns: []string{"acme"}}, "dns provider acme: provider acme serves it already"},
		{"another provider's name", "aaa", &named{name: "acme"}, `answers as provider acme, but its socket is aaa's`},
		{"a name not its own", "bbb", &named{name: "ccc"}, `answers as provider ccc, but its socket is bbb's`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := os.MkdirTemp("", "kpc")
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			var l logs
			r := &Registry{Dir: dir, Log: l.logf}
			ctx := context.Background()
			serveNamed(t, filepath.Join(dir, "acme", driver.ControllerSocket), &named{Fake: drivertest.New(), name: "acme", storage: block, dns: []string{"acme"}})
			r.scan(ctx, dir)
			if len(r.All()) != 1 {
				t.Fatalf("the first never registered: %s", l.all())
			}
			tc.second.Fake = drivertest.New()
			serveNamed(t, filepath.Join(dir, tc.folder, driver.ControllerSocket), tc.second)
			for range 3 {
				r.scan(ctx, dir)
			}
			if p, _, ok := r.Storage("acme-block"); !ok || p.Info.Name != "acme" {
				t.Fatalf("the class isn't the first provider's any more: %v\n%s", ok, l.all())
			}
			if p, ok := r.DNS("acme"); !ok || p.Info.Name != "acme" {
				t.Fatalf("the dns name isn't the first provider's any more: %v\n%s", ok, l.all())
			}
			if n := len(r.All()); n != 1 {
				t.Fatalf("%d providers registered, want only the first:\n%s", n, l.all())
			}
			got := l.all()
			if strings.Count(got, "refused") != 1 || !strings.Contains(got, tc.says) || !strings.Contains(got, filepath.Join(dir, tc.folder, driver.ControllerSocket)) {
				t.Fatalf("log, want one refusal saying %q:\n%s", tc.says, got)
			}
		})
	}
}

// In-process sides (Registry.Add) are refused the same way.
func TestAddRefusesAClassAnotherServes(t *testing.T) {
	r := &Registry{}
	ctx := context.Background()
	if err := r.Add(ctx, Local("acme", "1.0.0", &named{Fake: drivertest.New(), name: "acme", storage: []ksi.Class{{Name: "acme-block"}}})); err != nil {
		t.Fatal(err)
	}
	err := r.Add(ctx, Local("other", "1.0.0", &named{Fake: drivertest.New(), name: "other", storage: []ksi.Class{{Name: "acme-block"}}}))
	if err == nil || !strings.Contains(err.Error(), "storage driver acme-block: provider acme serves it already") {
		t.Fatalf("a second provider for one class: %v", err)
	}
	if p, _, _ := r.Storage("acme-block"); p.Info.Name != "acme" {
		t.Fatalf("the class is %s's now", p.Info.Name)
	}
}
