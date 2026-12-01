package drivertest

import (
	"context"
	"fmt"

	"google.golang.org/grpc"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/kai"
	"kevaso.com/core/sdk/kdi"
	"kevaso.com/core/sdk/khi"
	"kevaso.com/core/sdk/klbi"
	"kevaso.com/core/sdk/ksi"
)

// Client calls one side over the wire, every interface (one the side doesn't serve answers
// driver.ErrUnsupported).
type Client struct {
	Registrar *driver.Registrar
	Hosts     *khi.Client
	LBs       *klbi.Client
	Addresses *kai.AddressesClient
	Announcer *kai.AnnouncerClient
	Storage   *ksi.ControllerClient
	Node      *ksi.NodeClient
	DNS       *kdi.Client
	conn      *grpc.ClientConn
}

// NewClient is a Client on conn.
func NewClient(conn *grpc.ClientConn) *Client {
	return &Client{Registrar: driver.NewRegistrar(conn), Hosts: khi.NewClient(conn), LBs: klbi.NewClient(conn),
		Addresses: kai.NewAddressesClient(conn), Announcer: kai.NewAnnouncerClient(conn),
		Storage: ksi.NewControllerClient(conn), Node: ksi.NewNodeClient(conn), DNS: kdi.NewClient(conn), conn: conn}
}

// Close closes the connection.
func (c *Client) Close() error { return c.conn.Close() }

// Info is what a side says, all its GetInfos together.
type Info struct {
	driver.Info
	LoadBalancers []klbi.Class
	Networking    *klbi.Networking
	Storage       []ksi.Class
	DNS           []string
}

// Info registers like kevasod does (GetInfo, each interface's GetInfo, NotifyRegistrationStatus
// with every interface at v1) and returns what the side said.
func (c *Client) Info(ctx context.Context) (Info, error) {
	di, err := c.Registrar.GetInfo(ctx)
	if err != nil {
		return Info{}, fmt.Errorf("GetInfo: %w", err)
	}
	out := Info{Info: di}
	if _, ok := di.Interfaces[driver.KLBI]; ok {
		li, err := c.LBs.LoadBalancerInfo(ctx)
		if err != nil {
			return out, fmt.Errorf("klbi GetInfo: %w", err)
		}
		out.LoadBalancers, out.Networking = li.Classes, li.Networking
	}
	if _, ok := di.Interfaces[driver.KSI]; ok {
		if out.Storage, err = c.Storage.StorageClasses(ctx); err != nil {
			return out, fmt.Errorf("ksi GetInfo: %w", err)
		}
	}
	if _, ok := di.Interfaces[driver.KSINode]; ok {
		cs, err := c.Node.MountClasses(ctx)
		if err != nil {
			return out, fmt.Errorf("ksi.node GetInfo: %w", err)
		}
		out.Storage = append(out.Storage, cs...)
	}
	if _, ok := di.Interfaces[driver.KDI]; ok {
		if out.DNS, err = c.DNS.DNSProviders(ctx); err != nil {
			return out, fmt.Errorf("kdi GetInfo: %w", err)
		}
	}
	picked := map[string]string{}
	for name := range di.Interfaces {
		picked[name] = driver.V1
	}
	if err := c.Registrar.Notify(ctx, true, "", picked); err != nil {
		return out, fmt.Errorf("NotifyRegistrationStatus: %w", err)
	}
	return out, nil
}
