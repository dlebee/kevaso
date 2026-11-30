package plugins

import (
	"context"
	"fmt"
	"net"
	"sort"

	"google.golang.org/grpc"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/kai"
	"kevaso.com/core/sdk/kdi"
	"kevaso.com/core/sdk/khi"
	"kevaso.com/core/sdk/klbi"
	"kevaso.com/core/sdk/ksi"
)

// Info is what one provider side registered with: who it is, the interfaces it serves (and the
// version agreed for each), and what each of them declared in its GetInfo.
type Info struct {
	Name       string
	Version    string
	Interfaces map[string]string // interface (driver.KSI, …) → version
	// Hosts: it serves KHI (it recognises its own machines).
	Hosts bool
	// LoadBalancers and Networking are KLBI's; Storage KSI's (the controller side's classes, or a
	// node side's mount classes); DNS KDI's.
	LoadBalancers []klbi.Class
	Storage       []ksi.Class
	DNS           []string
	Networking    *klbi.Networking
}

// Serves reports whether the side serves interface iface.
func (i Info) Serves(iface string) bool { _, ok := i.Interfaces[iface]; return ok }

// Conn is a provider side's connection: every interface (calls to one it doesn't serve fail with
// driver.ErrUnsupported).
type Conn interface {
	Info(ctx context.Context) (Info, error)
	khi.Hosts
	klbi.LoadBalancers
	kai.Addresses
	kai.Announcer
	ksi.Controller
	ksi.Node
	kdi.DNS
}

// ours are the interfaces and versions this kevasod speaks.
var ours = map[string][]string{
	driver.KHI: {driver.V1}, driver.KSI: {driver.V1}, driver.KSINode: {driver.V1}, driver.KLBI: {driver.V1},
	driver.KAI: {driver.V1}, driver.KAINode: {driver.V1}, driver.KDI: {driver.V1},
}

// side adapts what a provider side serves to Conn: the interfaces it offered, and nothing else.
type side struct {
	name, version string
	offered       map[string][]string
	registrar     *driver.Registrar // nil: in core's process
	conn          *grpc.ClientConn  // nil: in core's process

	hosts     khi.Hosts
	lbs       klbi.LoadBalancers
	addrs     kai.Addresses
	announcer kai.Announcer
	storage   ksi.Controller
	node      ksi.Node
	dns       kdi.DNS
}

// Local is an in-process side named name serving whatever of the interfaces impl implements
// (tests, and built-in drivers).
func Local(name, version string, impl any) Conn {
	s := &side{name: name, version: version, offered: map[string][]string{}}
	if x, ok := impl.(khi.Hosts); ok {
		s.hosts, s.offered[driver.KHI] = x, []string{driver.V1}
	}
	if x, ok := impl.(klbi.LoadBalancers); ok {
		s.lbs, s.offered[driver.KLBI] = x, []string{driver.V1}
	}
	if x, ok := impl.(kai.Addresses); ok {
		s.addrs, s.offered[driver.KAI] = x, []string{driver.V1}
	}
	if x, ok := impl.(kai.Announcer); ok {
		s.announcer, s.offered[driver.KAINode] = x, []string{driver.V1}
	}
	if x, ok := impl.(ksi.Controller); ok {
		s.storage, s.offered[driver.KSI] = x, []string{driver.V1}
	}
	if x, ok := impl.(ksi.Node); ok {
		s.node, s.offered[driver.KSINode] = x, []string{driver.V1}
	}
	if x, ok := impl.(kdi.DNS); ok {
		s.dns, s.offered[driver.KDI] = x, []string{driver.V1}
	}
	return s
}

// Dial is the side at a unix socket.
func Dial(socket string) Conn { return remote(driver.Dial(socket)) }

// DialThrough is a side reached by dial (a worker's side, through its tunnel).
func DialThrough(target string, dial func(ctx context.Context) (net.Conn, error)) Conn {
	return remote(driver.DialWith(target, dial))
}

func remote(conn *grpc.ClientConn) *side {
	return &side{conn: conn, registrar: driver.NewRegistrar(conn),
		hosts: khi.NewClient(conn), lbs: klbi.NewClient(conn), addrs: kai.NewAddressesClient(conn), announcer: kai.NewAnnouncerClient(conn),
		storage: ksi.NewControllerClient(conn), node: ksi.NewNodeClient(conn), dns: kdi.NewClient(conn)}
}

// Close closes a remote side's connection.
func (s *side) Close() error {
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

// register asks a remote side what it is (GetInfo) and what each interface declares, picks the
// versions, and answers NotifyRegistrationStatus: accepted, or refused with why (refuse says so
// and sends that instead).
func (s *side) register(ctx context.Context, refuse func(Info) string) (Info, error) {
	if s.registrar == nil {
		return s.Info(ctx)
	}
	di, err := s.registrar.GetInfo(ctx)
	if err != nil {
		return Info{}, err
	}
	s.name, s.version, s.offered = di.Name, di.Version, di.Interfaces
	info, err := s.Info(ctx)
	why := ""
	if err != nil {
		why = err.Error()
	} else if refuse != nil {
		why = refuse(info)
	}
	if why == "" {
		if _, refused := driver.Negotiate(s.offered, ours); len(refused) > 0 {
			why = fmt.Sprintf("it offers %v, which this kevasod doesn't speak", refused)
		}
	}
	if nerr := s.registrar.Notify(ctx, why == "", why, info.Interfaces); nerr != nil && why == "" {
		return Info{}, fmt.Errorf("NotifyRegistrationStatus: %w", nerr)
	}
	if why != "" {
		return info, fmt.Errorf("refused: %s", why)
	}
	return info, err
}

// Info implements Conn: what each offered interface declares now.
func (s *side) Info(ctx context.Context) (Info, error) {
	picked, _ := driver.Negotiate(s.offered, ours)
	i := Info{Name: s.name, Version: s.version, Interfaces: picked}
	i.Hosts = i.Serves(driver.KHI)
	if i.Serves(driver.KLBI) {
		li, err := s.lbs.LoadBalancerInfo(ctx)
		if err != nil {
			return Info{}, fmt.Errorf("klbi GetInfo: %w", err)
		}
		i.LoadBalancers, i.Networking = li.Classes, li.Networking
	}
	if i.Serves(driver.KSI) {
		cs, err := s.storage.StorageClasses(ctx)
		if err != nil {
			return Info{}, fmt.Errorf("ksi GetInfo: %w", err)
		}
		i.Storage = append(i.Storage, cs...)
	}
	if i.Serves(driver.KSINode) {
		cs, err := s.node.MountClasses(ctx)
		if err != nil {
			return Info{}, fmt.Errorf("ksi.node GetInfo: %w", err)
		}
		i.Storage = mergeClasses(i.Storage, cs)
	}
	if i.Serves(driver.KDI) {
		names, err := s.dns.DNSProviders(ctx)
		if err != nil {
			return Info{}, fmt.Errorf("kdi GetInfo: %w", err)
		}
		i.DNS = names
	}
	return i, nil
}

// mergeClasses adds the classes of b not in a by name.
func mergeClasses(a, b []ksi.Class) []ksi.Class {
	have := map[string]bool{}
	for _, c := range a {
		have[c.Name] = true
	}
	for _, c := range b {
		if !have[c.Name] {
			a = append(a, c)
		}
	}
	sort.Slice(a, func(i, j int) bool { return a[i].Name < a[j].Name })
	return a
}

func (s *side) serves(iface string) bool { _, ok := s.offered[iface]; return ok }

func unsupported(s *side, iface string) error {
	return fmt.Errorf("provider %s doesn't serve %s here: %w", s.name, iface, driver.ErrUnsupported)
}

// DescribeHosts implements khi.Hosts.
func (s *side) DescribeHosts(ctx context.Context, hosts []khi.Host) ([]khi.HostInfo, error) {
	if !s.serves(driver.KHI) {
		return nil, unsupported(s, driver.KHI)
	}
	return s.hosts.DescribeHosts(ctx, hosts)
}

// LoadBalancerInfo implements klbi.LoadBalancers.
func (s *side) LoadBalancerInfo(ctx context.Context) (klbi.Info, error) {
	if !s.serves(driver.KLBI) {
		return klbi.Info{}, unsupported(s, driver.KLBI)
	}
	return s.lbs.LoadBalancerInfo(ctx)
}

// EnsureLoadBalancer implements klbi.LoadBalancers.
func (s *side) EnsureLoadBalancer(ctx context.Context, lb klbi.LoadBalancer) (klbi.LoadBalancerStatus, error) {
	if !s.serves(driver.KLBI) {
		return klbi.LoadBalancerStatus{}, unsupported(s, driver.KLBI)
	}
	return s.lbs.EnsureLoadBalancer(ctx, lb)
}

// DeleteLoadBalancer implements klbi.LoadBalancers.
func (s *side) DeleteLoadBalancer(ctx context.Context, ref klbi.LoadBalancerRef) error {
	if !s.serves(driver.KLBI) {
		return unsupported(s, driver.KLBI)
	}
	return s.lbs.DeleteLoadBalancer(ctx, ref)
}

// ReserveAddress implements kai.Addresses.
func (s *side) ReserveAddress(ctx context.Context, r kai.AddressReservation) (kai.AddressStatus, error) {
	if !s.serves(driver.KAI) {
		return kai.AddressStatus{}, unsupported(s, driver.KAI)
	}
	return s.addrs.ReserveAddress(ctx, r)
}

// ReleaseAddress implements kai.Addresses.
func (s *side) ReleaseAddress(ctx context.Context, ref kai.AddressRef) error {
	if !s.serves(driver.KAI) {
		return unsupported(s, driver.KAI)
	}
	return s.addrs.ReleaseAddress(ctx, ref)
}

// Announce implements kai.Announcer.
func (s *side) Announce(ctx context.Context, a kai.Announcement) error {
	if !s.serves(driver.KAINode) {
		return unsupported(s, driver.KAINode)
	}
	return s.announcer.Announce(ctx, a)
}

// Withdraw implements kai.Announcer.
func (s *side) Withdraw(ctx context.Context, a kai.Announcement) error {
	if !s.serves(driver.KAINode) {
		return unsupported(s, driver.KAINode)
	}
	return s.announcer.Withdraw(ctx, a)
}

// StorageClasses implements ksi.Controller.
func (s *side) StorageClasses(ctx context.Context) ([]ksi.Class, error) {
	if !s.serves(driver.KSI) {
		return nil, unsupported(s, driver.KSI)
	}
	return s.storage.StorageClasses(ctx)
}

// EnsureVolume implements ksi.Controller.
func (s *side) EnsureVolume(ctx context.Context, v ksi.Volume) (ksi.VolumeStatus, error) {
	if !s.serves(driver.KSI) {
		return ksi.VolumeStatus{}, unsupported(s, driver.KSI)
	}
	return s.storage.EnsureVolume(ctx, v)
}

// AttachVolume implements ksi.Controller.
func (s *side) AttachVolume(ctx context.Context, a ksi.Attachment) (ksi.AttachmentStatus, error) {
	if !s.serves(driver.KSI) {
		return ksi.AttachmentStatus{}, unsupported(s, driver.KSI)
	}
	return s.storage.AttachVolume(ctx, a)
}

// DetachVolume implements ksi.Controller.
func (s *side) DetachVolume(ctx context.Context, a ksi.Attachment) error {
	if !s.serves(driver.KSI) {
		return unsupported(s, driver.KSI)
	}
	return s.storage.DetachVolume(ctx, a)
}

// DeleteVolume implements ksi.Controller.
func (s *side) DeleteVolume(ctx context.Context, ref ksi.VolumeRef) error {
	if !s.serves(driver.KSI) {
		return unsupported(s, driver.KSI)
	}
	return s.storage.DeleteVolume(ctx, ref)
}

// GetVolume implements ksi.Controller.
func (s *side) GetVolume(ctx context.Context, ref ksi.VolumeRef) (ksi.VolumeStatus, error) {
	if !s.serves(driver.KSI) {
		return ksi.VolumeStatus{}, unsupported(s, driver.KSI)
	}
	return s.storage.GetVolume(ctx, ref)
}

// ExpandVolume implements ksi.Controller.
func (s *side) ExpandVolume(ctx context.Context, ref ksi.VolumeRef, sizeBytes int64) (ksi.ExpandStatus, error) {
	if !s.serves(driver.KSI) {
		return ksi.ExpandStatus{}, unsupported(s, driver.KSI)
	}
	return s.storage.ExpandVolume(ctx, ref, sizeBytes)
}

// MountClasses implements ksi.Node.
func (s *side) MountClasses(ctx context.Context) ([]ksi.Class, error) {
	if !s.serves(driver.KSINode) {
		return nil, unsupported(s, driver.KSINode)
	}
	return s.node.MountClasses(ctx)
}

// MountVolume implements ksi.Node.
func (s *side) MountVolume(ctx context.Context, m ksi.NodeMount) error {
	if !s.serves(driver.KSINode) {
		return unsupported(s, driver.KSINode)
	}
	return s.node.MountVolume(ctx, m)
}

// UnmountVolume implements ksi.Node.
func (s *side) UnmountVolume(ctx context.Context, m ksi.NodeMount) error {
	if !s.serves(driver.KSINode) {
		return unsupported(s, driver.KSINode)
	}
	return s.node.UnmountVolume(ctx, m)
}

// DNSProviders implements kdi.DNS.
func (s *side) DNSProviders(ctx context.Context) ([]string, error) {
	if !s.serves(driver.KDI) {
		return nil, unsupported(s, driver.KDI)
	}
	return s.dns.DNSProviders(ctx)
}

// EnsureRecord implements kdi.DNS.
func (s *side) EnsureRecord(ctx context.Context, r kdi.Record) error {
	if !s.serves(driver.KDI) {
		return unsupported(s, driver.KDI)
	}
	return s.dns.EnsureRecord(ctx, r)
}

// DeleteRecord implements kdi.DNS.
func (s *side) DeleteRecord(ctx context.Context, r kdi.Record) error {
	if !s.serves(driver.KDI) {
		return unsupported(s, driver.KDI)
	}
	return s.dns.DeleteRecord(ctx, r)
}

var _ Conn = (*side)(nil)
