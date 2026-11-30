package bgp

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/server"

	v1 "kevaso.com/core/api/v1"
)

func TestCommunities(t *testing.T) {
	got, err := Communities([]string{"65000:1", "0:0"})
	if err != nil || len(got) != 2 || got[0] != 65000<<16|1 || got[1] != 0 {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"65000", "70000:1", "1:70000", "a:b"} {
		if _, err := Communities([]string{bad}); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

func TestPath(t *testing.T) {
	p, err := Path(netip.MustParseAddr("203.0.113.7"), []uint32{65000<<16 | 1})
	if err != nil || len(p.Pattrs) != 3 {
		t.Fatalf("%v %v", p, err)
	}
	var pfx api.IPAddressPrefix
	if err := p.Nlri.UnmarshalTo(&pfx); err != nil || pfx.Prefix != "203.0.113.7" || pfx.PrefixLen != 32 {
		t.Fatalf("nlri %+v %v", &pfx, err)
	}
	if p, _ := Path(netip.MustParseAddr("203.0.113.7"), nil); len(p.Pattrs) != 2 {
		t.Fatal("no communities: no communities attribute")
	}
}

// The announcer peers with a real BGP speaker on loopback and announces the addresses it is given,
// withdrawing one that goes.
func TestAnnouncerAnnouncesAndWithdraws(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// The peer: a gobgp listening on 127.0.0.1:17179, AS 65000, taking anything.
	peer := server.NewBgpServer()
	go peer.Serve()
	defer peer.Stop()
	if err := peer.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{Asn: 65000, RouterId: "10.0.0.2", ListenPort: 17179, ListenAddresses: []string{"127.0.0.1"}}}); err != nil {
		t.Skipf("can't listen for the test peer: %v", err)
	}
	if err := peer.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{Conf: &api.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65001},
		Transport: &api.Transport{PassiveMode: true}}}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	addrs := []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("203.0.113.8")}
	a := &Announcer{
		Spec: v1.BGPPeeringSpec{LocalASN: 65001, RouterID: "10.0.0.1", Communities: []string{"65000:1"},
			Peers: []v1.BGPPeer{{Address: "127.0.0.1", ASN: 65000}}},
		Every: 50 * time.Millisecond,
		Addresses: func() ([]netip.Addr, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]netip.Addr(nil), addrs...), nil
		},
	}
	a.dial = &api.Transport{RemotePort: 17179} // the test peer's port (BGP's is 179)
	go func() { _ = a.Run(ctx) }()
	routes := func() map[string]bool {
		got := map[string]bool{}
		_ = peer.ListPath(ctx, &api.ListPathRequest{TableType: api.TableType_GLOBAL, Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}},
			func(d *api.Destination) { got[d.Prefix] = true })
		return got
	}
	wait := func(what string, ok func(map[string]bool) bool) {
		t.Helper()
		for ctx.Err() == nil {
			if ok(routes()) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%s: never; the peer has %v", what, routes())
	}
	wait("both announced", func(r map[string]bool) bool { return r["203.0.113.7/32"] && r["203.0.113.8/32"] })
	mu.Lock()
	addrs = addrs[:1]
	mu.Unlock()
	wait("the second withdrawn", func(r map[string]bool) bool { return r["203.0.113.7/32"] && !r["203.0.113.8/32"] })
}
