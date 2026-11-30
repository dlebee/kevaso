package worker

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/store"
)

// The worker announces for the one BGPPeering that selects its Host (kevaso.com/ labels too), starts
// again when it changes, stops when none selects it, and announces for none while two do.
func TestAnnounceFollowsTheSelectingPeering(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	srv, err := apiserver.New(store.NewMemory(0), clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer func() { cancel(); ts.Close() }()
	c := client.New(ts.URL)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tm := func(k string) meta.TypeMeta { return meta.TypeMeta{APIVersion: v1.APIVersion, Kind: k} }
	h := &v1.Host{TypeMeta: tm("Host"), ObjectMeta: meta.ObjectMeta{Name: "w1"},
		Spec: v1.HostSpec{ExternalIP: "198.51.100.1", Region: "us-ord", Components: v1.HostComponents{Worker: &v1.WorkerSpec{}}}}
	must(c.Create(ctx, h))
	peering := func(name, region string, asn uint32) *v1.BGPPeering {
		return &v1.BGPPeering{TypeMeta: tm("BGPPeering"), ObjectMeta: meta.ObjectMeta{Name: name},
			Spec: v1.BGPPeeringSpec{HostSelector: map[string]string{v1.LabelRegion: region}, LocalASN: 65001, RouterID: "10.0.0.1",
				Peers: []v1.BGPPeer{{Address: "2600:3c0f:18:34::1", ASN: asn, Multihop: 16}}}}
	}
	var mu sync.Mutex
	var runs []uint32 // the peer ASN of each start
	running := 0
	a := &Announce{HostName: "w1", Peerings: informer.New(c, "BGPPeering"), Hosts: informer.New(c, "Host"),
		Run: func(ctx context.Context, spec v1.BGPPeeringSpec) error {
			mu.Lock()
			runs = append(runs, spec.Peers[0].ASN)
			running++
			mu.Unlock()
			<-ctx.Done()
			mu.Lock()
			running--
			mu.Unlock()
			return nil
		}}
	for _, inf := range []*informer.Informer{a.Peerings, a.Hosts} {
		go inf.Run(ctx)
		inf.WaitSynced(ctx)
	}
	state := func() (int, []uint32) {
		mu.Lock()
		defer mu.Unlock()
		return running, append([]uint32(nil), runs...)
	}
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for ctx.Err() == nil {
			a.Sync(ctx)
			if ok() {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		n, r := state()
		t.Fatalf("%s: never (running %d, runs %v)", what, n, r)
	}
	must(c.Create(ctx, peering("other-region", "us-east", 1)))
	time.Sleep(100 * time.Millisecond)
	a.Sync(ctx)
	if n, _ := state(); n != 0 {
		t.Fatal("announcing for a peering of another region")
	}
	must(c.Create(ctx, peering("us-ord", "us-ord", 65000)))
	eventually("announcing for us-ord", func() bool { n, r := state(); return n == 1 && len(r) == 1 && r[0] == 65000 })
	if p, _ := a.Status(); p != "us-ord" {
		t.Fatalf("status %q", p)
	}
	var p v1.BGPPeering
	must(c.Get(ctx, "BGPPeering", "", "us-ord", &p))
	p.Spec.Peers[0].ASN = 65010
	must(c.Update(ctx, &p))
	eventually("started again for the changed peering", func() bool { n, r := state(); return n == 1 && len(r) == 2 && r[1] == 65010 })

	must(c.Create(ctx, peering("us-ord-2", "us-ord", 7)))
	eventually("none while two select it", func() bool {
		n, _ := state()
		_, why := a.Status()
		return n == 0 && strings.Contains(why, "us-ord, us-ord-2")
	})
	must(c.Delete(ctx, "BGPPeering", "", "us-ord-2"))
	eventually("back to one", func() bool { n, _ := state(); return n == 1 })
	must(c.Delete(ctx, "BGPPeering", "", "us-ord"))
	eventually("stopped with no peering", func() bool { n, _ := state(); return n == 0 })
}
