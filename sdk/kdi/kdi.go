// Package kdi is KDI, the Kevaso DNS Interface: a provider's controller side keeps record sets
// for DNSRecords (an Ingress's host names among them) and ACME dns01.
package kdi

import (
	"context"

	"google.golang.org/grpc"

	"kevaso.com/core/sdk/driver"
	pb "kevaso.com/core/sdk/kdi/kdipb"
)

// Record is a DNS record set: every value of one name and type.
type Record struct {
	Provider string   `json:"provider"` // the DNS provider's name (GetInfo)
	Name     string   `json:"name"`     // fully qualified, without the trailing dot
	Type     string   `json:"type"`     // A | AAAA | TXT | CNAME
	Values   []string `json:"values"`
	TTL      int      `json:"ttl,omitempty"`
	// Owner marks the record as this cluster's (e.g. kevaso:CLUSTER/ingress/NAMESPACE/NAME): a
	// driver never changes or deletes a record set someone else owns.
	Owner string `json:"owner"`
}

// DNS is KDI.
type DNS interface {
	DNSProviders(ctx context.Context) ([]string, error)
	EnsureRecord(ctx context.Context, r Record) error
	DeleteRecord(ctx context.Context, r Record) error
}

func recordTo(r Record) *pb.Record {
	return &pb.Record{Provider: r.Provider, Name: r.Name, Type: r.Type, Values: r.Values, Ttl: int32(r.TTL), Owner: r.Owner}
}

func recordFrom(m *pb.Record) Record {
	return Record{Provider: m.GetProvider(), Name: m.GetName(), Type: m.GetType(), Values: m.GetValues(), TTL: int(m.GetTtl()), Owner: m.GetOwner()}
}

type server struct {
	pb.UnimplementedDNSServer
	d DNS
}

func (s server) GetInfo(ctx context.Context, _ *pb.GetInfoRequest) (*pb.DNSInfo, error) {
	n, err := s.d.DNSProviders(ctx)
	if err != nil {
		return nil, driver.ToStatus(err)
	}
	return &pb.DNSInfo{Names: n}, nil
}

func (s server) EnsureRecord(ctx context.Context, r *pb.Record) (*pb.EnsureRecordResponse, error) {
	return &pb.EnsureRecordResponse{}, driver.ToStatus(s.d.EnsureRecord(ctx, recordFrom(r)))
}

func (s server) DeleteRecord(ctx context.Context, r *pb.Record) (*pb.DeleteRecordResponse, error) {
	return &pb.DeleteRecordResponse{}, driver.ToStatus(s.d.DeleteRecord(ctx, recordFrom(r)))
}

// Service is d as a side's KDI service.
func Service(d DNS) driver.Service {
	return driver.Service{Interface: driver.KDI, Register: func(g *grpc.Server) { pb.RegisterDNSServer(g, server{d: d}) }}
}

// Client calls a side's KDI.
type Client struct{ c pb.DNSClient }

// NewClient is a KDI client on conn.
func NewClient(conn grpc.ClientConnInterface) *Client { return &Client{c: pb.NewDNSClient(conn)} }

// DNSProviders implements DNS.
func (c *Client) DNSProviders(ctx context.Context) ([]string, error) {
	r, err := c.c.GetInfo(ctx, &pb.GetInfoRequest{})
	if err != nil {
		return nil, driver.FromStatus(err)
	}
	return r.GetNames(), nil
}

// EnsureRecord implements DNS.
func (c *Client) EnsureRecord(ctx context.Context, r Record) error {
	_, err := c.c.EnsureRecord(ctx, recordTo(r))
	return driver.FromStatus(err)
}

// DeleteRecord implements DNS.
func (c *Client) DeleteRecord(ctx context.Context, r Record) error {
	_, err := c.c.DeleteRecord(ctx, recordTo(r))
	return driver.FromStatus(err)
}

var _ DNS = (*Client)(nil)
