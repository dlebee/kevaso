// Package kai is KAI, the Kevaso Address Interface. Its controller side (Addresses) holds an
// address apart from any load balancer for one IP object (classes with reserve); its node side
// (Announcer, on a worker) announces an address while kevasod has it on the host for a silo
// there, and withdraws it when the silo leaves. kevasod calls the announcer: the driver never
// watches the host.
package kai

import (
	"context"

	"google.golang.org/grpc"

	"kevaso.com/core/sdk/driver"
	pb "kevaso.com/core/sdk/kai/kaipb"
)

// AddressReservation is an address held apart from any load balancer, for one IP object.
type AddressReservation struct {
	Class     string `json:"class"`
	ID        string `json:"id"` // stable: the IP's UID
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Region    string `json:"region"` // where to reserve it
	// Family is IPv4 ("", the default) or IPv6 (only asked of a provider declaring ProviderIPv6).
	Family string `json:"family,omitempty"`
	// Address asks for this one (an address you already own at the provider); empty: any.
	Address     string            `json:"address,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"` // in the provider's domain, untouched
}

// AddressStatus is a reserved address.
type AddressStatus struct {
	Address string `json:"address"`
	Region  string `json:"region"`
	// Handle is the driver's, given back on release (it may say whether it reserved the address or
	// was given one already yours, which it then never gives up).
	Handle string `json:"handle,omitempty"`
}

// AddressRef names a reserved address to release, or, for a class that can't reserve, the load
// balancer that is an IP's address (ID: the IP's UID).
type AddressRef struct {
	Class   string `json:"class"`
	ID      string `json:"id"`
	Address string `json:"address,omitempty"`
	Handle  string `json:"handle,omitempty"`
}

// Addresses is KAI's controller side. Both calls are idempotent by ID. For the classes that can't
// reserve, ReleaseAddress deletes the load balancer that is the IP's address.
type Addresses interface {
	ReserveAddress(ctx context.Context, r AddressReservation) (AddressStatus, error)
	ReleaseAddress(ctx context.Context, ref AddressRef) error
}

// Announcement is one address on this host.
type Announcement struct {
	Address string `json:"address"`
	Class   string `json:"class"`
	Region  string `json:"region"` // the host's region (its Host's status.provider)
}

// Announcer is KAI's node side: announce while kevasod has the address here, withdraw when it
// takes it away. Both are idempotent.
type Announcer interface {
	Announce(ctx context.Context, a Announcement) error
	Withdraw(ctx context.Context, a Announcement) error
}

type addressesServer struct {
	pb.UnimplementedAddressesServer
	a Addresses
}

func (s addressesServer) ReserveAddress(ctx context.Context, r *pb.AddressReservation) (*pb.AddressStatus, error) {
	st, err := s.a.ReserveAddress(ctx, AddressReservation{Class: r.GetClass(), ID: r.GetId(), Namespace: r.GetNamespace(),
		Name: r.GetName(), Region: r.GetRegion(), Family: r.GetFamily(), Address: r.GetAddress(), Annotations: r.GetAnnotations()})
	if err != nil {
		return nil, driver.ToStatus(err)
	}
	return &pb.AddressStatus{Address: st.Address, Region: st.Region, Handle: st.Handle}, nil
}

func (s addressesServer) ReleaseAddress(ctx context.Context, r *pb.AddressRef) (*pb.ReleaseAddressResponse, error) {
	err := s.a.ReleaseAddress(ctx, AddressRef{Class: r.GetClass(), ID: r.GetId(), Address: r.GetAddress(), Handle: r.GetHandle()})
	return &pb.ReleaseAddressResponse{}, driver.ToStatus(err)
}

type announcerServer struct {
	pb.UnimplementedAnnouncerServer
	a Announcer
}

func announcementFrom(m *pb.Announcement) Announcement {
	return Announcement{Address: m.GetAddress(), Class: m.GetClass(), Region: m.GetRegion()}
}

func (s announcerServer) Announce(ctx context.Context, r *pb.Announcement) (*pb.AnnounceResponse, error) {
	return &pb.AnnounceResponse{}, driver.ToStatus(s.a.Announce(ctx, announcementFrom(r)))
}

func (s announcerServer) Withdraw(ctx context.Context, r *pb.Announcement) (*pb.WithdrawResponse, error) {
	return &pb.WithdrawResponse{}, driver.ToStatus(s.a.Withdraw(ctx, announcementFrom(r)))
}

// AddressesService is a as a side's KAI controller service.
func AddressesService(a Addresses) driver.Service {
	return driver.Service{Interface: driver.KAI, Register: func(g *grpc.Server) { pb.RegisterAddressesServer(g, addressesServer{a: a}) }}
}

// AnnouncerService is a as a side's KAI node service.
func AnnouncerService(a Announcer) driver.Service {
	return driver.Service{Interface: driver.KAINode, Register: func(g *grpc.Server) { pb.RegisterAnnouncerServer(g, announcerServer{a: a}) }}
}

// AddressesClient calls a side's KAI controller service.
type AddressesClient struct{ c pb.AddressesClient }

// NewAddressesClient is a KAI controller client on conn.
func NewAddressesClient(conn grpc.ClientConnInterface) *AddressesClient {
	return &AddressesClient{c: pb.NewAddressesClient(conn)}
}

// ReserveAddress implements Addresses.
func (c *AddressesClient) ReserveAddress(ctx context.Context, r AddressReservation) (AddressStatus, error) {
	st, err := c.c.ReserveAddress(ctx, &pb.AddressReservation{Class: r.Class, Id: r.ID, Namespace: r.Namespace, Name: r.Name,
		Region: r.Region, Family: r.Family, Address: r.Address, Annotations: r.Annotations})
	if err != nil {
		return AddressStatus{}, driver.FromStatus(err)
	}
	return AddressStatus{Address: st.GetAddress(), Region: st.GetRegion(), Handle: st.GetHandle()}, nil
}

// ReleaseAddress implements Addresses.
func (c *AddressesClient) ReleaseAddress(ctx context.Context, ref AddressRef) error {
	_, err := c.c.ReleaseAddress(ctx, &pb.AddressRef{Class: ref.Class, Id: ref.ID, Address: ref.Address, Handle: ref.Handle})
	return driver.FromStatus(err)
}

// AnnouncerClient calls a side's KAI node service.
type AnnouncerClient struct{ c pb.AnnouncerClient }

// NewAnnouncerClient is a KAI node client on conn.
func NewAnnouncerClient(conn grpc.ClientConnInterface) *AnnouncerClient {
	return &AnnouncerClient{c: pb.NewAnnouncerClient(conn)}
}

// Announce implements Announcer.
func (c *AnnouncerClient) Announce(ctx context.Context, a Announcement) error {
	_, err := c.c.Announce(ctx, &pb.Announcement{Address: a.Address, Class: a.Class, Region: a.Region})
	return driver.FromStatus(err)
}

// Withdraw implements Announcer.
func (c *AnnouncerClient) Withdraw(ctx context.Context, a Announcement) error {
	_, err := c.c.Withdraw(ctx, &pb.Announcement{Address: a.Address, Class: a.Class, Region: a.Region})
	return driver.FromStatus(err)
}

var (
	_ Addresses = (*AddressesClient)(nil)
	_ Announcer = (*AnnouncerClient)(nil)
)
