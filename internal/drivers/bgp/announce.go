// Package bgp is the worker's built-in address announcer (ADR 0013): it announces, over BGP, the
// /32s the worker puts on the loopback for the silos that are reached on a shared address while
// they run here, to the peers a BGPPeering names, and withdraws each as soon as it leaves the
// loopback. A provider controller writes the BGPPeering (the Linode controller: its route servers,
// ASNs and community, per region); nothing of a provider runs on the host. It came from
// provider-linode's node side (modelled on Linode's lelastic, Apache-2.0; research E031).
package bgp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/server"
	"google.golang.org/protobuf/types/known/anypb"

	v1 "kevaso.com/core/api/v1"
)

// Announcer announces the loopback's shared addresses to a BGPPeering's peers.
type Announcer struct {
	Spec  v1.BGPPeeringSpec
	Every time.Duration // how often to look at the loopback (default 2s)
	Log   func(string, ...any)
	// Addresses lists what to announce (default: the loopback's global IPv4 /32s).
	Addresses func() ([]netip.Addr, error)
	// OnPeer hears each peer's session state (Established, Active, …).
	OnPeer func(peer, state string)

	dial *api.Transport // tests: where to reach the peers (BGP's port 179 otherwise)
}

// LoopbackAddresses are lo's global IPv4 /32s (not 127/8, not link-local).
func LoopbackAddresses() ([]netip.Addr, error) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return nil, err
	}
	addrs, err := lo.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP.To4())
		if ones, bits := n.Mask.Size(); !ok || ones != 32 || bits != 32 || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

func (a *Announcer) log(f string, args ...any) {
	if a.Log != nil {
		a.Log(f, args...)
	}
}

// Communities parses "ASN:VALUE" communities into BGP's 32-bit form.
func Communities(in []string) ([]uint32, error) {
	var out []uint32
	for _, c := range in {
		hi, lo, ok := strings.Cut(c, ":")
		h, err1 := strconv.ParseUint(hi, 10, 16)
		l, err2 := strconv.ParseUint(lo, 10, 16)
		if !ok || err1 != nil || err2 != nil {
			return nil, fmt.Errorf("community %q: want ASN:VALUE, each 0 to 65535", c)
		}
		out = append(out, uint32(h)<<16|uint32(l))
	}
	return out, nil
}

// Path is the announcement of ip/32 with the communities.
func Path(ip netip.Addr, communities []uint32) (*api.Path, error) {
	nlri, err := anypb.New(&api.IPAddressPrefix{Prefix: ip.String(), PrefixLen: 32})
	if err != nil {
		return nil, err
	}
	family := &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}
	origin, _ := anypb.New(&api.OriginAttribute{Origin: 2})
	nh, _ := anypb.New(&api.MpReachNLRIAttribute{Family: family, Nlris: []*anypb.Any{nlri}})
	attrs := []*anypb.Any{origin, nh}
	if len(communities) > 0 {
		com, _ := anypb.New(&api.CommunitiesAttribute{Communities: communities})
		attrs = append(attrs, com)
	}
	return &api.Path{Family: family, Nlri: nlri, Pattrs: attrs}, nil
}

// Run announces until ctx ends; on return every route is withdrawn (the sessions close).
func (a *Announcer) Run(ctx context.Context) error {
	sp := a.Spec
	coms, err := Communities(sp.Communities)
	if err != nil {
		return err
	}
	list := a.Addresses
	if list == nil {
		list = LoopbackAddresses
	}
	s := server.NewBgpServer()
	go s.Serve()
	defer s.Stop()
	if err := s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{Asn: sp.LocalASN, RouterId: sp.RouterID, ListenPort: -1}}); err != nil {
		return err
	}
	if err := s.WatchEvent(ctx, &api.WatchEventRequest{Peer: &api.WatchEventRequest_Peer{}}, func(r *api.WatchEventResponse) {
		if p := r.GetPeer(); p != nil && p.Type == api.WatchEventResponse_PeerEvent_STATE {
			a.log("BGP peer %s: %s", p.Peer.Conf.NeighborAddress, p.Peer.State.SessionState)
			if a.OnPeer != nil {
				a.OnPeer(p.Peer.Conf.NeighborAddress, p.Peer.State.SessionState.String())
			}
		}
	}); err != nil {
		return err
	}
	t := sp.Timers
	if t.ConnectRetry == 0 {
		t.ConnectRetry = 5
	}
	if t.HoldTime == 0 {
		t.HoldTime = 9
	}
	if t.Keepalive == 0 {
		t.Keepalive = 3
	}
	for _, p := range sp.Peers {
		peer := &api.Peer{
			ApplyPolicy: &api.ApplyPolicy{ // send ours, take nothing
				ExportPolicy: &api.PolicyAssignment{Name: "out", Direction: api.PolicyDirection_EXPORT, DefaultAction: api.RouteAction_ACCEPT},
				ImportPolicy: &api.PolicyAssignment{Name: "in", Direction: api.PolicyDirection_IMPORT, DefaultAction: api.RouteAction_REJECT},
			},
			Conf:   &api.PeerConf{NeighborAddress: p.Address, PeerAsn: p.ASN, Description: "BGPPeering peer"},
			Timers: &api.Timers{Config: &api.TimersConfig{ConnectRetry: t.ConnectRetry, HoldTime: t.HoldTime, KeepaliveInterval: t.Keepalive}},
			AfiSafis: []*api.AfiSafi{
				{Config: &api.AfiSafiConfig{Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}, Enabled: true}},
				{Config: &api.AfiSafiConfig{Family: &api.Family{Afi: api.Family_AFI_IP6, Safi: api.Family_SAFI_UNICAST}, Enabled: true}},
			},
		}
		if a.dial != nil {
			peer.Transport = a.dial
		}
		if p.Multihop > 0 {
			peer.EbgpMultihop = &api.EbgpMultihop{Enabled: true, MultihopTtl: p.Multihop}
		}
		if err := s.AddPeer(ctx, &api.AddPeerRequest{Peer: peer}); err != nil {
			return fmt.Errorf("BGP peer %s: %w", p.Address, err)
		}
	}
	every := a.Every
	if every <= 0 {
		every = 2 * time.Second
	}
	announced := map[netip.Addr]*api.Path{}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		want, err := list()
		if err != nil {
			a.log("loopback: %v", err)
		}
		wanted := map[netip.Addr]bool{}
		for _, ip := range want {
			wanted[ip] = true
			if announced[ip] != nil {
				continue
			}
			p, err := Path(ip, coms)
			if err != nil {
				return err
			}
			if _, err := s.AddPath(ctx, &api.AddPathRequest{Path: p}); err != nil {
				a.log("announce %s: %v", ip, err)
				continue
			}
			announced[ip] = p
			a.log("announcing %s", ip)
		}
		for ip, p := range announced {
			if wanted[ip] {
				continue
			}
			if err := s.DeletePath(ctx, &api.DeletePathRequest{Path: p}); err != nil {
				a.log("withdraw %s: %v", ip, err)
				continue
			}
			delete(announced, ip)
			a.log("withdrew %s", ip)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
