// Package drivertest is a fake provider, in memory: every interface, with knobs to make
// operations take a while (ErrInProgress) or fail. Core's tests use it; a provider's tests can
// compare against it.
package drivertest

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/kai"
	"kevaso.com/core/sdk/kdi"
	"kevaso.com/core/sdk/khi"
	"kevaso.com/core/sdk/klbi"
	"kevaso.com/core/sdk/ksi"
)

// Fake is an in-memory plugin named "fake" with classes fake-lb (node ports: its address is the
// balancer's, so it can't reserve or send), fake-lb-filtered (the same, filtering client
// sources), fake-ip (announced: reserves addresses apart from load balancers, which follow the
// silo in a region and can be sent from),
// fake-block (a device), fake-share (mounted by the node side, global topology)
// and DNS provider fake-dns. Node returns its node side on one host; all node sides share the
// fake's volumes, like hosts sharing a network filesystem.
type Fake struct {
	mu sync.Mutex
	// Machines: a host's external or internal IP → what the plugin knows about it (only these are
	// its own).
	Machines map[string]khi.HostInfo
	LBs      map[string]klbi.LoadBalancer // by ID
	// Reserved are fake-ip's reserved addresses, by ID (an IP's UID).
	Reserved map[string]kai.AddressStatus
	Volumes  map[string]*FakeVolume // by handle
	Records  map[string]kdi.Record  // by name/type
	// Mounts are the node sides' mounts of fake-share volumes: "HOST:PATH" → handle.
	Mounts map[string]string
	// DetachCalls before a detach completes (0: at once); counts down per volume.
	DetachSlow int
	// Networking, if set, is what Info declares instead of FakeNetworking.
	Networking *klbi.Networking
	// BalancerIPv6: its node-port balancers answer on IPv6 too (like a Linode NodeBalancer), at
	// 2001:db8:b::<their IPv4>.
	BalancerIPv6 bool
	// Fail, if set, is returned by every mutating call.
	Fail error
	// ShareRefused, if set, is what fake-ip answers when asked to share an address with its
	// holder's host (an account limit, say); SetShareRefused changes it while plugins run.
	ShareRefused error
	Calls        []string
	next         int
	lbAddr       map[string]string // a node-port balancer's address, by its group (sharedBy)
}

// SetShareRefused sets ShareRefused (nil: shares again).
func (f *Fake) SetShareRefused(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ShareRefused = err
}

// sharedBy is the group a balancer is in: services in one namespace naming the same
// fake.kevaso.com/balancer share one balancer (one address); any other is its own (its ID).
func sharedBy(lb klbi.LoadBalancer) string {
	if b := lb.Annotations[klbi.Domain("fake")+AnnotationBalancer]; b != "" {
		return lb.Namespace + "/" + b
	}
	return lb.ID
}

// FakeVolume is a fake block volume.
type FakeVolume struct {
	ksi.Volume
	Handle     string
	AttachedTo string // machine ID
	detachLeft int
}

// New returns an empty fake.
func New() *Fake {
	return &Fake{Machines: map[string]khi.HostInfo{}, LBs: map[string]klbi.LoadBalancer{}, Reserved: map[string]kai.AddressStatus{}, lbAddr: map[string]string{},
		Volumes: map[string]*FakeVolume{}, Records: map[string]kdi.Record{}, Mounts: map[string]string{}}
}

// Fake classes.
const (
	ClassBlock = "fake-block"
	ClassShare = "fake-share"
	// ClassFilteredLB is a node-port class whose load balancer filters client sources.
	ClassFilteredLB = "fake-lb-filtered"
	// ClassLB is the node-port class; ClassIP the announced one, which reserves addresses.
	ClassLB = "fake-lb"
	ClassIP = "fake-ip"
)

func (f *Fake) call(s string, args ...any) error {
	f.Calls = append(f.Calls, fmt.Sprintf(s, args...))
	return f.Fail
}

// Name and Version are the fake provider's.
const (
	Name    = "fake"
	Version = "0.0.0"
)

func lbClasses() []klbi.Class {
	return []klbi.Class{
		{Name: ClassLB, OwnHostsOnly: true, NodePorts: true, Follows: klbi.FollowsRegion},
		{Name: ClassFilteredLB, OwnHostsOnly: true, NodePorts: true, FiltersSources: true, Follows: klbi.FollowsRegion},
		{Name: ClassIP, OwnHostsOnly: true, Announce: true, Reserve: true, SendsFrom: true, Follows: klbi.FollowsRegion},
	}
}

func storageClasses() []ksi.Class {
	return []ksi.Class{
		{Name: ClassBlock, OwnHostsOnly: true},
		{Name: ClassShare, Topology: ksi.TopologyGlobal, Reach: ksi.ReachMount},
	}
}

// LoadBalancerInfo implements klbi.LoadBalancers.
func (f *Fake) LoadBalancerInfo(context.Context) (klbi.Info, error) {
	return klbi.Info{Classes: lbClasses(), Networking: f.networking()}, nil
}

// StorageClasses implements ksi.Controller.
func (f *Fake) StorageClasses(context.Context) ([]ksi.Class, error) { return storageClasses(), nil }

// DNSProviders implements kdi.DNS.
func (f *Fake) DNSProviders(context.Context) ([]string, error) { return []string{"fake-dns"}, nil }

func (f *Fake) networking() *klbi.Networking {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Networking != nil {
		return f.Networking
	}
	return FakeNetworking()
}

// The fake's annotations (in its domain, fake.kevaso.com/).
const (
	AnnotationBalancer      = "balancer"        // string, a name: services naming the same one share it
	AnnotationBalancerSize  = "balancer-size"   // enum: small | medium | large
	AnnotationConnections   = "max-connections" // int, 1 to 10000
	AnnotationProxyProtocol = "proxy-protocol"  // bool
	AnnotationIPTag         = "tag"             // string, on an IP
)

// FakeNetworking is what the fake declares by default: Provider IPs and load balancers in two
// regions, its own hosts only, a balancer with its own address (no kept IP in front, like a
// Linode NodeBalancer) that doesn't keep the client's address, and an annotation of each type.
func FakeNetworking() *klbi.Networking {
	one, most := int64(1), int64(10000)
	return &klbi.Networking{ProviderIPs: true, LoadBalancers: true, Reach: klbi.FollowsRegion,
		Regions: []string{"ca-central", "us-ord"}, OwnHostsOnly: true,
		Annotations: []klbi.Annotation{
			{Key: AnnotationBalancer, Description: "share a balancer: services naming the same one share it", Pattern: `[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?`},
			{Key: AnnotationBalancerSize, Description: "the balancer's size", Type: klbi.AnnotationEnum, Values: []string{"small", "medium", "large"}},
			{Key: AnnotationConnections, Description: "connections the balancer accepts at once", Type: klbi.AnnotationInt, Min: &one, Max: &most},
			{Key: AnnotationProxyProtocol, Description: "send the client's address in the PROXY protocol", Type: klbi.AnnotationBool},
			{Key: AnnotationIPTag, Description: "a tag on the reserved address", On: []string{klbi.OnIP}},
		}}
}

// DescribeHosts implements khi.Hosts.
func (f *Fake) DescribeHosts(_ context.Context, hosts []khi.Host) ([]khi.HostInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []khi.HostInfo
	for _, h := range hosts {
		for _, a := range []string{h.ExternalIP, h.InternalIP} {
			if m, ok := f.Machines[a]; ok && a != "" {
				m.Name = h.Name
				out = append(out, m)
				break
			}
		}
	}
	return out, nil
}

// EnsureLoadBalancer implements klbi.LoadBalancers.
func (f *Fake) EnsureLoadBalancer(_ context.Context, lb klbi.LoadBalancer) (klbi.LoadBalancerStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ensure-lb %s %s", lb.Class, lb.ID); err != nil {
		return klbi.LoadBalancerStatus{}, err
	}
	if len(lb.Backends) == 0 && len(lb.Ports) == 0 { // parked: it keeps its address, sends nowhere
		if _, ok := f.LBs[lb.ID]; !ok {
			return klbi.LoadBalancerStatus{}, driver.ErrNotFound
		}
		f.LBs[lb.ID] = lb
		return klbi.LoadBalancerStatus{Address: f.lbAddr[sharedBy(lb)], AddressIPv6: f.lbAddr6(f.lbAddr[sharedBy(lb)])}, nil
	}
	for k := range lb.Annotations {
		if err := fakeAnnotation(k); err != nil {
			return klbi.LoadBalancerStatus{}, err
		}
	}
	for _, p := range lb.Ports {
		for k := range p.Annotations {
			if err := fakeAnnotation(k); err != nil {
				return klbi.LoadBalancerStatus{}, fmt.Errorf("port %s of %s: %w", p.Name, p.Service, err)
			}
		}
		if lb.Class != ClassIP && len(p.Backends) == 0 {
			return klbi.LoadBalancerStatus{}, fmt.Errorf("port %s of %s has no backends", p.Name, p.Service)
		}
	}
	if len(lb.Backends) == 0 {
		return klbi.LoadBalancerStatus{}, fmt.Errorf("no backends")
	}
	if lb.Class == ClassIP {
		if lb.Address == "" {
			return klbi.LoadBalancerStatus{}, fmt.Errorf("fake-ip needs an address")
		}
		if !f.reserved(lb.Address) { // a balancer is its service's; the address it answers on, a kept IP's
			return klbi.LoadBalancerStatus{}, fmt.Errorf("fake-ip: %s isn't reserved", lb.Address)
		}
		if f.ShareRefused != nil {
			return klbi.LoadBalancerStatus{}, f.ShareRefused
		}
		f.LBs[lb.ID] = lb
		return klbi.LoadBalancerStatus{Address: lb.Address}, nil
	}
	f.LBs[lb.ID] = lb
	// A balancer's address is its own for its whole life (shared by the services sharing it):
	// the lowest free from 198.51.100.10.
	g := sharedBy(lb)
	if f.lbAddr[g] == "" {
		taken := map[string]bool{}
		for _, a := range f.lbAddr {
			taken[a] = true
		}
		for n := 10; ; n++ {
			if a := netip.AddrFrom4([4]byte{198, 51, 100, byte(n)}).String(); !taken[a] {
				f.lbAddr[g] = a
				break
			}
		}
	}
	return klbi.LoadBalancerStatus{Address: f.lbAddr[g], AddressIPv6: f.lbAddr6(f.lbAddr[g]), SourceRanges: []string{"192.168.255.0/24"}}, nil
}

// LBAddr6 is the IPv6 address its node-port balancer at v4 answers on ("" without BalancerIPv6).
func (f *Fake) LBAddr6(v4 string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lbAddr6(v4)
}

// lbAddr6 is a node-port balancer's IPv6 address when BalancerIPv6 (its IPv4 in the last 32 bits).
func (f *Fake) lbAddr6(v4 string) string {
	a, err := netip.ParseAddr(v4)
	if !f.BalancerIPv6 || err != nil {
		return ""
	}
	b := a.As4()
	return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0x0b, 12: b[0], 13: b[1], 14: b[2], 15: b[3]}).String()
}

// FakeAnnotations are the annotations the fake knows (it refuses others in its domain): the
// ones it declares (FakeNetworking) and fake.kevaso.com/algorithm.
var FakeAnnotations = func() []string {
	out := []string{"fake.kevaso.com/algorithm"}
	for _, a := range FakeNetworking().Annotations {
		out = append(out, klbi.Domain("fake")+a.Key)
	}
	return out
}()

func fakeAnnotation(k string) error {
	if strings.HasPrefix(k, "fake.kevaso.com/") && !slices.Contains(FakeAnnotations, k) {
		return fmt.Errorf("unknown annotation %s (the fake knows %s): %w", k, strings.Join(FakeAnnotations, ", "), driver.ErrUnsupported)
	}
	return nil
}

// LBOf is the load balancer in namespace ns with a port for holder (silo/NAME or service/NAME),
// with only that holder's ports (ok false if none).
func (f *Fake) LBOf(ns, holder string) (klbi.LoadBalancer, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := make([]string, 0, len(f.LBs))
	for id := range f.LBs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		lb := f.LBs[id]
		if lb.Namespace != ns {
			continue
		}
		var mine []klbi.Port
		for _, p := range lb.Ports {
			if p.Service == holder {
				mine = append(mine, p)
			}
		}
		if len(mine) > 0 {
			lb.Ports = mine
			return lb, true
		}
	}
	return klbi.LoadBalancer{}, false
}

// reserved says whether addr is one of fake-ip's reservations.
func (f *Fake) reserved(addr string) bool {
	for _, r := range f.Reserved {
		if r.Address == addr {
			return true
		}
	}
	return false
}

// DeleteLoadBalancer implements klbi.LoadBalancers.
func (f *Fake) DeleteLoadBalancer(_ context.Context, ref klbi.LoadBalancerRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("delete-lb %s", ref.ID); err != nil {
		return err
	}
	lb, ok := f.LBs[ref.ID]
	if !ok {
		return driver.ErrNotFound
	}
	delete(f.LBs, ref.ID)
	g := sharedBy(lb)
	for _, o := range f.LBs {
		if sharedBy(o) == g {
			return nil // still shared: the balancer stays, with the others' ports
		}
	}
	delete(f.lbAddr, g) // its last service gone: the balancer with it
	return nil
}

// ReserveAddress implements kai.Addresses: fake-ip only, 203.0.113.100 onwards (or the one
// asked for), idempotent by ID.
func (f *Fake) ReserveAddress(_ context.Context, r kai.AddressReservation) (kai.AddressStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("reserve-address %s %s", r.Class, r.ID); err != nil {
		return kai.AddressStatus{}, err
	}
	if r.Class != ClassIP {
		return kai.AddressStatus{}, fmt.Errorf("class %s holds no address apart from a load balancer: %w", r.Class, driver.ErrUnsupported)
	}
	if st, ok := f.Reserved[r.ID]; ok {
		return st, nil
	}
	if r.Region == "" {
		return kai.AddressStatus{}, fmt.Errorf("reserving an address needs a region")
	}
	taken := map[string]bool{}
	for _, st := range f.Reserved {
		taken[st.Address] = true
	}
	addr := r.Address
	handle := "adopted:" + addr
	if r.Family == "IPv6" && (f.Networking == nil || !f.Networking.ProviderIPv6) {
		return kai.AddressStatus{}, fmt.Errorf("fake declares no IPv6 Provider IPs: %w", driver.ErrUnsupported)
	}
	if addr == "" {
		for n := 100; ; n++ {
			a := netip.AddrFrom4([4]byte{203, 0, 113, byte(n)}).String()
			if r.Family == "IPv6" { // 2001:db8:f::N (documentation range)
				a = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0x0f, 14: byte(n >> 8), 15: byte(n)}).String()
			}
			if !taken[a] {
				addr, handle = a, "reserved:"+a
				break
			}
		}
	} else if taken[addr] {
		return kai.AddressStatus{}, fmt.Errorf("%s is reserved for another IP: %w", addr, driver.ErrConflict)
	}
	st := kai.AddressStatus{Address: addr, Region: r.Region, Handle: handle}
	f.Reserved[r.ID] = st
	return st, nil
}

// ReleaseAddress implements kai.Addresses: fake-ip's reservation (refused while a load
// balancer still shares it), or for the node-port classes the load balancer keyed by the IP.
func (f *Fake) ReleaseAddress(_ context.Context, ref kai.AddressRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("release-address %s %s", ref.Class, ref.ID); err != nil {
		return err
	}
	if ref.Class != ClassIP {
		lb, ok := f.LBs[ref.ID]
		if !ok {
			return driver.ErrNotFound
		}
		delete(f.LBs, ref.ID)
		delete(f.lbAddr, sharedBy(lb))
		return nil
	}
	if _, ok := f.Reserved[ref.ID]; !ok {
		return driver.ErrNotFound
	}
	for _, lb := range f.LBs {
		if lb.Address != "" && lb.Address == f.Reserved[ref.ID].Address {
			return fmt.Errorf("%s still fronts %s's balancer: %w", lb.Address, lb.Name, driver.ErrConflict)
		}
	}
	delete(f.Reserved, ref.ID)
	return nil
}

// EnsureVolume implements ksi.Controller.
func (f *Fake) EnsureVolume(_ context.Context, v ksi.Volume) (ksi.VolumeStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ensure-volume %s", v.ID); err != nil {
		return ksi.VolumeStatus{}, err
	}
	for _, x := range f.Volumes {
		if x.ID == v.ID {
			if v.SizeBytes > x.SizeBytes { // grows (online); never shrinks
				x.SizeBytes = v.SizeBytes
			}
			return ksi.VolumeStatus{Handle: x.Handle, Region: x.Region, SizeBytes: x.SizeBytes, SizeEnforced: x.Class == ClassBlock}, nil
		}
	}
	f.next++
	h := fmt.Sprintf("vol-%d", f.next)
	switch v.Class {
	case ClassBlock:
	case ClassShare: // a folder on a shared filesystem: anywhere, so no region
		h, v.Region = fmt.Sprintf("share-%d", f.next), ""
	default:
		return ksi.VolumeStatus{}, fmt.Errorf("storage class %s: %w", v.Class, driver.ErrUnsupported)
	}
	f.Volumes[h] = &FakeVolume{Volume: v, Handle: h}
	// A block volume's size is its device's; the fake share enforces none (like a folder without a quota).
	return ksi.VolumeStatus{Handle: h, Region: v.Region, SizeBytes: v.SizeBytes, SizeEnforced: v.Class == ClassBlock}, nil
}

// AttachVolume implements ksi.Controller.
func (f *Fake) AttachVolume(_ context.Context, a ksi.Attachment) (ksi.AttachmentStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("attach %s %s", a.Handle, a.Host.ID); err != nil {
		return ksi.AttachmentStatus{}, err
	}
	v, ok := f.Volumes[a.Handle]
	switch {
	case !ok:
		return ksi.AttachmentStatus{}, driver.ErrNotFound
	case v.Class != ClassBlock:
		return ksi.AttachmentStatus{}, fmt.Errorf("%s volumes are mounted by the node side, not attached: %w", v.Class, driver.ErrUnsupported)
	case v.Region != a.Host.Region:
		return ksi.AttachmentStatus{}, fmt.Errorf("volume in %s, host in %s", v.Region, a.Host.Region)
	case v.AttachedTo != "" && v.AttachedTo != a.Host.ID:
		return ksi.AttachmentStatus{}, fmt.Errorf("attached to %s: %w", v.AttachedTo, driver.ErrConflict)
	}
	v.AttachedTo = a.Host.ID
	return ksi.AttachmentStatus{Device: "/dev/disk/by-id/fake-" + v.Handle}, nil
}

// DetachVolume implements ksi.Controller.
func (f *Fake) DetachVolume(_ context.Context, a ksi.Attachment) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("detach %s", a.Handle); err != nil {
		return err
	}
	v, ok := f.Volumes[a.Handle]
	if !ok || v.AttachedTo == "" {
		return nil
	}
	if v.detachLeft == 0 && f.DetachSlow > 0 {
		v.detachLeft = f.DetachSlow + 1
	}
	if v.detachLeft > 1 {
		v.detachLeft--
		return fmt.Errorf("volume %s still detaching: %w", v.Handle, driver.ErrInProgress)
	}
	v.detachLeft = 0
	v.AttachedTo = ""
	return nil
}

// GetVolume implements ksi.Controller: what the fake holds under the handle, or ErrNotFound.
func (f *Fake) GetVolume(_ context.Context, ref ksi.VolumeRef) (ksi.VolumeStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("get-volume %s", ref.Handle); err != nil {
		return ksi.VolumeStatus{}, err
	}
	v, ok := f.Volumes[ref.Handle]
	if !ok {
		return ksi.VolumeStatus{}, driver.ErrNotFound
	}
	return ksi.VolumeStatus{Handle: v.Handle, Region: v.Region, SizeBytes: v.SizeBytes}, nil
}

// ExpandVolume implements ksi.Controller: the fake's volume grows to sizeBytes (never shrinks);
// its block class asks for the filesystem to be grown where it is attached, its share class doesn't.
func (f *Fake) ExpandVolume(_ context.Context, ref ksi.VolumeRef, sizeBytes int64) (ksi.ExpandStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("expand-volume %s %d", ref.Handle, sizeBytes); err != nil {
		return ksi.ExpandStatus{}, err
	}
	v, ok := f.Volumes[ref.Handle]
	if !ok {
		return ksi.ExpandStatus{}, driver.ErrNotFound
	}
	if sizeBytes > v.SizeBytes {
		v.SizeBytes = sizeBytes
	}
	return ksi.ExpandStatus{SizeBytes: v.SizeBytes, NodeExpansion: v.Class == ClassBlock}, nil
}

// DeleteVolume implements ksi.Controller.
func (f *Fake) DeleteVolume(_ context.Context, ref ksi.VolumeRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("delete-volume %s", ref.Handle); err != nil {
		return err
	}
	v, ok := f.Volumes[ref.Handle]
	if !ok {
		return driver.ErrNotFound
	}
	if v.AttachedTo != "" {
		return fmt.Errorf("volume %s is attached", ref.Handle)
	}
	for at, h := range f.Mounts {
		if h == ref.Handle {
			return fmt.Errorf("volume %s is mounted at %s", ref.Handle, at)
		}
	}
	delete(f.Volumes, ref.Handle)
	return nil
}

// EnsureRecord implements kdi.DNS.
func (f *Fake) EnsureRecord(_ context.Context, r kdi.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("ensure-record %s %s", r.Name, r.Type); err != nil {
		return err
	}
	k := r.Name + "/" + r.Type
	if who := f.nameOwner(r.Name); who != "" && who != r.Owner { // one owner per name, as real providers keep it
		return fmt.Errorf("%s is owned by %q: %w", r.Name, who, driver.ErrConflict)
	}
	f.Records[k] = r
	return nil
}

// nameOwner is who owns name's records ("": nobody). Called with f.mu held.
func (f *Fake) nameOwner(name string) string {
	for _, cur := range f.Records {
		if cur.Name == name {
			return cur.Owner
		}
	}
	return ""
}

// DeleteRecord implements kdi.DNS.
func (f *Fake) DeleteRecord(_ context.Context, r kdi.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("delete-record %s %s", r.Name, r.Type); err != nil {
		return err
	}
	k := r.Name + "/" + r.Type
	cur, ok := f.Records[k]
	if !ok {
		return driver.ErrNotFound
	}
	if cur.Owner != r.Owner {
		return fmt.Errorf("%s is owned by %q: %w", k, cur.Owner, driver.ErrConflict)
	}
	delete(f.Records, k)
	return nil
}

// FakeNode is the fake's node side on one host.
type FakeNode struct {
	f    *Fake
	Host string
}

// Node returns the fake's node side on host.
func (f *Fake) Node(host string) *FakeNode { return &FakeNode{f: f, Host: host} }

// MountClasses implements ksi.Node: the node side serves only the mount classes.
func (n *FakeNode) MountClasses(context.Context) ([]ksi.Class, error) {
	var out []ksi.Class
	for _, c := range storageClasses() {
		if c.Mounted() {
			out = append(out, c)
		}
	}
	return out, nil
}

// MountVolume implements ksi.Node.
func (n *FakeNode) MountVolume(_ context.Context, m ksi.NodeMount) error {
	n.f.mu.Lock()
	defer n.f.mu.Unlock()
	if err := n.f.call("mount %s %s %s", n.Host, m.Handle, m.Path); err != nil {
		return err
	}
	v, ok := n.f.Volumes[m.Handle]
	switch {
	case !ok:
		return fmt.Errorf("volume %s: %w", m.Handle, driver.ErrNotFound)
	case v.Class != ClassShare:
		return fmt.Errorf("%s volumes aren't mounted by the node side: %w", v.Class, driver.ErrUnsupported)
	case m.Path == "":
		return fmt.Errorf("mount %s: no path", m.Handle)
	}
	at := n.Host + ":" + m.Path
	if cur, ok := n.f.Mounts[at]; ok && cur != m.Handle {
		return fmt.Errorf("%s already has %s mounted: %w", at, cur, driver.ErrConflict)
	}
	n.f.Mounts[at] = m.Handle
	return nil
}

// UnmountVolume implements ksi.Node.
func (n *FakeNode) UnmountVolume(_ context.Context, m ksi.NodeMount) error {
	n.f.mu.Lock()
	defer n.f.mu.Unlock()
	if err := n.f.call("unmount %s %s", n.Host, m.Path); err != nil {
		return err
	}
	delete(n.f.Mounts, n.Host+":"+m.Path)
	return nil
}

// MountsOf returns the paths where handle is mounted, as HOST:PATH.
func (f *Fake) MountsOf(handle string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for at, h := range f.Mounts {
		if h == handle {
			out = append(out, at)
		}
	}
	sort.Strings(out)
	return out
}

// CallLog returns the calls so far.
func (f *Fake) CallLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.Calls...)
}

// Snapshot returns copies, for assertions.
func (f *Fake) Snapshot() (lbs map[string]klbi.LoadBalancer, vols map[string]FakeVolume, recs map[string]kdi.Record) {
	f.mu.Lock()
	defer f.mu.Unlock()
	lbs, vols, recs = map[string]klbi.LoadBalancer{}, map[string]FakeVolume{}, map[string]kdi.Record{}
	for k, v := range f.LBs {
		lbs[k] = v
	}
	for k, v := range f.Volumes {
		vols[k] = *v
	}
	for k, v := range f.Records {
		recs[k] = v
	}
	return
}

var (
	_ khi.Hosts          = (*Fake)(nil)
	_ klbi.LoadBalancers = (*Fake)(nil)
	_ kai.Addresses      = (*Fake)(nil)
	_ ksi.Controller     = (*Fake)(nil)
	_ kdi.DNS            = (*Fake)(nil)
	_ ksi.Node           = (*FakeNode)(nil)
)
