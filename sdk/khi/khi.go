// Package khi is KHI, the Kevaso Host Interface: a provider's controller side says which of the
// cluster's hosts are its own machines (their ID, region, private address at the provider). Core
// records it on the Host (status.provider), and the provider's other drivers act on it.
package khi

import (
	"context"

	"google.golang.org/grpc"

	"kevaso.com/core/sdk/driver"
	pb "kevaso.com/core/sdk/khi/khipb"
)

// Host is a cluster host, as the control plane knows it.
type Host struct {
	Name       string `json:"name"`
	InternalIP string `json:"internalIP,omitempty"` // spec.internalIP, as the operator declared it
	ExternalIP string `json:"externalIP,omitempty"` // spec.externalIP
}

// HostInfo is what a provider knows about one of its own machines.
type HostInfo struct {
	Name           string `json:"name"`                     // the Host's name
	ID             string `json:"id"`                       // the provider's ID for the machine
	Region         string `json:"region"`                   // the provider's region, e.g. ca-central
	PrivateAddress string `json:"privateAddress,omitempty"` // its private address in the region, if any
}

// Hosts is KHI: it recognises the provider's own machines; hosts it doesn't know are left out.
type Hosts interface {
	DescribeHosts(ctx context.Context, hosts []Host) ([]HostInfo, error)
}

// InfoTo is h on the wire.
func InfoTo(h HostInfo) *pb.HostInfo {
	return &pb.HostInfo{Name: h.Name, Id: h.ID, Region: h.Region, PrivateAddress: h.PrivateAddress}
}

// InfoFrom is a wire HostInfo.
func InfoFrom(h *pb.HostInfo) HostInfo {
	return HostInfo{Name: h.GetName(), ID: h.GetId(), Region: h.GetRegion(), PrivateAddress: h.GetPrivateAddress()}
}

// InfosTo is hs on the wire.
func InfosTo(hs []HostInfo) []*pb.HostInfo {
	out := make([]*pb.HostInfo, 0, len(hs))
	for _, h := range hs {
		out = append(out, InfoTo(h))
	}
	return out
}

// InfosFrom is wire HostInfos.
func InfosFrom(hs []*pb.HostInfo) []HostInfo {
	var out []HostInfo
	for _, h := range hs {
		out = append(out, InfoFrom(h))
	}
	return out
}

type server struct {
	pb.UnimplementedHostsServer
	h Hosts
}

func (s server) DescribeHosts(ctx context.Context, r *pb.DescribeHostsRequest) (*pb.DescribeHostsResponse, error) {
	var in []Host
	for _, h := range r.GetHosts() {
		in = append(in, Host{Name: h.GetName(), InternalIP: h.GetInternalIp(), ExternalIP: h.GetExternalIp()})
	}
	out, err := s.h.DescribeHosts(ctx, in)
	if err != nil {
		return nil, driver.ToStatus(err)
	}
	return &pb.DescribeHostsResponse{Hosts: InfosTo(out)}, nil
}

// Service is h as a side's KHI service.
func Service(h Hosts) driver.Service {
	return driver.Service{Interface: driver.KHI, Register: func(g *grpc.Server) { pb.RegisterHostsServer(g, server{h: h}) }}
}

// Client calls a side's KHI.
type Client struct{ c pb.HostsClient }

// NewClient is a KHI client on conn.
func NewClient(conn grpc.ClientConnInterface) *Client { return &Client{c: pb.NewHostsClient(conn)} }

// DescribeHosts implements Hosts.
func (c *Client) DescribeHosts(ctx context.Context, hosts []Host) ([]HostInfo, error) {
	req := &pb.DescribeHostsRequest{}
	for _, h := range hosts {
		req.Hosts = append(req.Hosts, &pb.Host{Name: h.Name, InternalIp: h.InternalIP, ExternalIp: h.ExternalIP})
	}
	r, err := c.c.DescribeHosts(ctx, req)
	if err != nil {
		return nil, driver.FromStatus(err)
	}
	return InfosFrom(r.GetHosts()), nil
}

var _ Hosts = (*Client)(nil)
