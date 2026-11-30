// Package klbi is KLBI, the Kevaso Load Balancer Interface: a provider's controller side gives an
// address reaching some ports of services (type LoadBalancer, or an IP's holder), and says, in
// GetInfo, its classes and what its provider does for services and IPs (Networking). The request
// says what is needed; how it is met (one balancer per request, or one shared with a rule per
// request) is the driver's choice. Every call is idempotent and keyed by an ID core picks.
package klbi

import (
	"context"

	"google.golang.org/grpc"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/khi"
	pb "kevaso.com/core/sdk/klbi/klbipb"
)

// Class is one load-balancer class.
type Class struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// OwnHostsOnly: only the provider's machines (KHI) can be its backends.
	OwnHostsOnly bool `json:"ownHostsOnly,omitempty"`
	// Announce: the address is routed to whichever host has the silo; that host puts it on its
	// loopback and the provider's node side announces it (KAI's Announcer).
	Announce bool `json:"announce,omitempty"`
	// NodePorts: the balancer sends to each backend host on a node port, which the host forwards.
	NodePorts bool `json:"nodePorts,omitempty"`
	// FiltersSources: the balancer itself accepts clients only from each port's Sources. A class
	// whose address isn't announced must, for any port with sources; without it such ports are
	// left out (design §7.2d: never open wider than asked).
	FiltersSources bool `json:"filtersSources,omitempty"`
	// Reserve: the class can hold an address apart from any balancer (KAI's Addresses), so an IP
	// of the class exists before its service and outlives it.
	Reserve bool `json:"reserve,omitempty"`
	// Follows: where an address can go with the silo holding it: host, region (the default), or
	// global.
	Follows string `json:"follows,omitempty"`
	// SendsFrom: the address is on the silo's host while the silo is there, so its outgoing
	// traffic can leave from it (egress.source: sameAsService).
	SendsFrom bool `json:"sendsFrom,omitempty"`
}

// Where an address can follow its silo (Class.Follows, Networking.Reach).
const (
	FollowsHost   = "host"
	FollowsRegion = "region"
	FollowsGlobal = "global"
)

// Info is what a side's KLBI serves.
type Info struct {
	Classes    []Class
	Networking *Networking
}

// LoadBalancer is what is asked for one ID: every port, each with its own backends.
type LoadBalancer struct {
	Class     string `json:"class"`
	ID        string `json:"id"`        // stable: the IP's or the service's UID
	Namespace string `json:"namespace"` // the IP's or service's
	Name      string `json:"name"`
	// Address is an address it must answer on (the held IP's), for classes that reserve.
	Address string `json:"address,omitempty"`
	Ports   []Port `json:"ports"`
	// Backends are every port's backends together; Hosts every host of the provider's in the
	// cluster (an announced address is shared with all of them, so it can follow the silo).
	Backends []khi.HostInfo `json:"backends"`
	Hosts    []khi.HostInfo `json:"hosts,omitempty"`
	// Annotations are in the provider's domain (PROVIDER.kevaso.com/…), untouched.
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Port is one service port: where it goes and, for NodePorts classes, the backend port.
type Port struct {
	Name        string            `json:"name"`
	Protocol    string            `json:"protocol"` // TCP | UDP
	Port        int               `json:"port"`
	NodePort    int               `json:"nodePort,omitempty"`
	Sources     []string          `json:"sources,omitempty"` // client CIDRs (FiltersSources classes); nil: anywhere
	Service     string            `json:"service,omitempty"` // silo/NAME | service/NAME
	Backends    []khi.HostInfo    `json:"backends,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// LoadBalancerStatus is where the request is reachable.
type LoadBalancerStatus struct {
	Address      string   `json:"address"`
	AddressIPv6  string   `json:"addressIPv6,omitempty"`
	SourceRanges []string `json:"sourceRanges,omitempty"` // where it reaches the hosts from (NodePorts)
}

// LoadBalancerRef names a load balancer to delete.
type LoadBalancerRef struct {
	Class   string `json:"class"`
	ID      string `json:"id"`
	Address string `json:"address,omitempty"`
}

// LoadBalancers is KLBI. For a class that reserves, DeleteLoadBalancer unshares the address from
// the hosts and keeps the reservation. For one that doesn't, the balancer is the IP's address and
// is never deleted while the IP lives: with no backends and no ports it is parked (it keeps its
// address and sends nowhere, answering ErrNotFound if there's none to park), and KAI's
// ReleaseAddress deletes it with the IP.
type LoadBalancers interface {
	LoadBalancerInfo(ctx context.Context) (Info, error)
	EnsureLoadBalancer(ctx context.Context, lb LoadBalancer) (LoadBalancerStatus, error)
	DeleteLoadBalancer(ctx context.Context, ref LoadBalancerRef) error
}

// ── wire ──

func classesTo(cs []Class) []*pb.Class {
	out := make([]*pb.Class, 0, len(cs))
	for _, c := range cs {
		out = append(out, &pb.Class{Name: c.Name, Description: c.Description, OwnHostsOnly: c.OwnHostsOnly, Announce: c.Announce, NodePorts: c.NodePorts,
			FiltersSources: c.FiltersSources, Reserve: c.Reserve, Follows: c.Follows, SendsFrom: c.SendsFrom})
	}
	return out
}

func classesFrom(cs []*pb.Class) []Class {
	out := make([]Class, 0, len(cs))
	for _, c := range cs {
		out = append(out, Class{Name: c.GetName(), Description: c.GetDescription(), OwnHostsOnly: c.GetOwnHostsOnly(), Announce: c.GetAnnounce(), NodePorts: c.GetNodePorts(),
			FiltersSources: c.GetFiltersSources(), Reserve: c.GetReserve(), Follows: c.GetFollows(), SendsFrom: c.GetSendsFrom()})
	}
	return out
}

func networkingTo(n *Networking) *pb.Networking {
	if n == nil {
		return nil
	}
	out := &pb.Networking{ProviderIps: n.ProviderIPs, LoadBalancers: n.LoadBalancers, FrontWithIp: n.FrontWithIP,
		KeepsClientIp: n.KeepsClientIP, Reach: n.Reach, Regions: n.Regions, OwnHostsOnly: n.OwnHostsOnly,
		ProviderIpv6: n.ProviderIPv6, NoProviderIpv6: n.NoProviderIPv6}
	for _, a := range n.Annotations {
		out.Annotations = append(out.Annotations, &pb.Annotation{Key: a.Key, Description: a.Description, Type: a.Type,
			Values: a.Values, Pattern: a.Pattern, Min: a.Min, Max: a.Max, On: a.On})
	}
	return out
}

func networkingFrom(m *pb.Networking) *Networking {
	if m == nil {
		return nil
	}
	out := &Networking{ProviderIPs: m.GetProviderIps(), LoadBalancers: m.GetLoadBalancers(), FrontWithIP: m.GetFrontWithIp(),
		KeepsClientIP: m.GetKeepsClientIp(), Reach: m.GetReach(), Regions: m.GetRegions(), OwnHostsOnly: m.GetOwnHostsOnly(),
		ProviderIPv6: m.GetProviderIpv6(), NoProviderIPv6: m.GetNoProviderIpv6()}
	for _, a := range m.GetAnnotations() {
		out.Annotations = append(out.Annotations, Annotation{Key: a.GetKey(), Description: a.GetDescription(), Type: a.GetType(),
			Values: a.GetValues(), Pattern: a.GetPattern(), Min: a.Min, Max: a.Max, On: a.GetOn()})
	}
	return out
}

func lbTo(lb LoadBalancer) *pb.LoadBalancer {
	m := &pb.LoadBalancer{Class: lb.Class, Id: lb.ID, Namespace: lb.Namespace, Name: lb.Name, Address: lb.Address,
		Backends: khi.InfosTo(lb.Backends), Hosts: khi.InfosTo(lb.Hosts), Annotations: lb.Annotations}
	for _, p := range lb.Ports {
		m.Ports = append(m.Ports, &pb.Port{Name: p.Name, Protocol: p.Protocol, Port: int32(p.Port), NodePort: int32(p.NodePort), Sources: p.Sources,
			Service: p.Service, Backends: khi.InfosTo(p.Backends), Annotations: p.Annotations})
	}
	return m
}

func lbFrom(m *pb.LoadBalancer) LoadBalancer {
	lb := LoadBalancer{Class: m.GetClass(), ID: m.GetId(), Namespace: m.GetNamespace(), Name: m.GetName(), Address: m.GetAddress(),
		Backends: khi.InfosFrom(m.GetBackends()), Hosts: khi.InfosFrom(m.GetHosts()), Annotations: m.GetAnnotations()}
	for _, p := range m.GetPorts() {
		lb.Ports = append(lb.Ports, Port{Name: p.GetName(), Protocol: p.GetProtocol(), Port: int(p.GetPort()), NodePort: int(p.GetNodePort()), Sources: p.GetSources(),
			Service: p.GetService(), Backends: khi.InfosFrom(p.GetBackends()), Annotations: p.GetAnnotations()})
	}
	return lb
}

type server struct {
	pb.UnimplementedLoadBalancersServer
	l LoadBalancers
}

func (s server) GetInfo(ctx context.Context, _ *pb.GetInfoRequest) (*pb.LoadBalancerInfo, error) {
	i, err := s.l.LoadBalancerInfo(ctx)
	if err != nil {
		return nil, driver.ToStatus(err)
	}
	return &pb.LoadBalancerInfo{Classes: classesTo(i.Classes), Networking: networkingTo(i.Networking)}, nil
}

func (s server) EnsureLoadBalancer(ctx context.Context, r *pb.LoadBalancer) (*pb.LoadBalancerStatus, error) {
	st, err := s.l.EnsureLoadBalancer(ctx, lbFrom(r))
	if err != nil {
		return nil, driver.ToStatus(err)
	}
	return &pb.LoadBalancerStatus{Address: st.Address, AddressIpv6: st.AddressIPv6, SourceRanges: st.SourceRanges}, nil
}

func (s server) DeleteLoadBalancer(ctx context.Context, r *pb.LoadBalancerRef) (*pb.DeleteLoadBalancerResponse, error) {
	err := s.l.DeleteLoadBalancer(ctx, LoadBalancerRef{Class: r.GetClass(), ID: r.GetId(), Address: r.GetAddress()})
	return &pb.DeleteLoadBalancerResponse{}, driver.ToStatus(err)
}

// Service is l as a side's KLBI service.
func Service(l LoadBalancers) driver.Service {
	return driver.Service{Interface: driver.KLBI, Register: func(g *grpc.Server) { pb.RegisterLoadBalancersServer(g, server{l: l}) }}
}

// Client calls a side's KLBI.
type Client struct{ c pb.LoadBalancersClient }

// NewClient is a KLBI client on conn.
func NewClient(conn grpc.ClientConnInterface) *Client {
	return &Client{c: pb.NewLoadBalancersClient(conn)}
}

// LoadBalancerInfo implements LoadBalancers.
func (c *Client) LoadBalancerInfo(ctx context.Context) (Info, error) {
	r, err := c.c.GetInfo(ctx, &pb.GetInfoRequest{})
	if err != nil {
		return Info{}, driver.FromStatus(err)
	}
	return Info{Classes: classesFrom(r.GetClasses()), Networking: networkingFrom(r.GetNetworking())}, nil
}

// EnsureLoadBalancer implements LoadBalancers.
func (c *Client) EnsureLoadBalancer(ctx context.Context, lb LoadBalancer) (LoadBalancerStatus, error) {
	r, err := c.c.EnsureLoadBalancer(ctx, lbTo(lb))
	if err != nil {
		return LoadBalancerStatus{}, driver.FromStatus(err)
	}
	return LoadBalancerStatus{Address: r.GetAddress(), AddressIPv6: r.GetAddressIpv6(), SourceRanges: r.GetSourceRanges()}, nil
}

// DeleteLoadBalancer implements LoadBalancers.
func (c *Client) DeleteLoadBalancer(ctx context.Context, ref LoadBalancerRef) error {
	_, err := c.c.DeleteLoadBalancer(ctx, &pb.LoadBalancerRef{Class: ref.Class, Id: ref.ID, Address: ref.Address})
	return driver.FromStatus(err)
}

var _ LoadBalancers = (*Client)(nil)
