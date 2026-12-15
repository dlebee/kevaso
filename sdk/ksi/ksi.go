// Package ksi is KSI, the Kevaso Storage Interface, shaped like CSI. A provider's controller side
// creates, attaches, detaches and deletes volumes (Controller); its node side mounts the volumes of
// classes that reach a host by mount (Node). A StorageClass names the driver (a class this package's
// GetInfo lists) and its parameters, a JSON object the driver defines; every call carries them,
// each secretRef in them replaced by the value it names (Params decodes them). Every call is idempotent and keyed by an ID core picks
// (the silo's UID and the volume's name); one not done yet answers driver.ErrInProgress.
package ksi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"google.golang.org/grpc"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/khi"
	pb "kevaso.com/core/sdk/ksi/ksipb"
)

// Class is one storage driver a side serves.
type Class struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// OwnHostsOnly: only the provider's machines (KHI) can use it, in the region the volume is in.
	OwnHostsOnly bool `json:"ownHostsOnly,omitempty"`
	// Topology: from where a volume can be attached, which is what lets a silo move with its data:
	// host (pinned, the default), zone, region, or global.
	Topology string `json:"topology,omitempty"`
	// Reach: device (the default: the controller side attaches a block device, which kevasod
	// formats once and mounts) or mount (nothing is attached: the node side mounts it where kevasod
	// says, holding whatever credentials that takes).
	Reach string `json:"reach,omitempty"`
}

// Mounted reports whether the class's volumes are mounted by the node side.
func (c Class) Mounted() bool { return c.Reach == ReachMount }

// How storage reaches a host.
const (
	ReachDevice = "device"
	ReachMount  = "mount"
)

// Storage topologies.
const (
	TopologyHost   = "host"
	TopologyZone   = "zone"
	TopologyRegion = "region"
	TopologyGlobal = "global"
)

// Volume is a volume for one silo's volume.
type Volume struct {
	Class     string `json:"class"`
	ID        string `json:"id"`   // stable, UID/NAME: a claim's UID and name, or a silo's UID and its own disk's volume name
	Name      string `json:"name"` // a label for humans (provider side)
	SizeBytes int64  `json:"sizeBytes"`
	Region    string `json:"region"` // where to create it (the silo's host's)
	// Parameters are the StorageClass's, JSON, secrets resolved in them: never logged or kept.
	Parameters json.RawMessage `json:"-"`
}

// VolumeStatus is a created volume.
type VolumeStatus struct {
	Handle    string `json:"handle"`
	Region    string `json:"region"`
	SizeBytes int64  `json:"sizeBytes,omitempty"`
	// SizeEnforced: the volume can't grow past SizeBytes. EnsureVolume is called again when the
	// silo's size grows: a driver that enforces sizes grows it.
	SizeEnforced bool `json:"sizeEnforced,omitempty"`
}

// Attachment attaches a volume to a host, or detaches it.
type Attachment struct {
	Class  string       `json:"class"`
	Handle string       `json:"handle"`
	Host   khi.HostInfo `json:"host"`
	// Parameters are the StorageClass's, JSON, secrets resolved in them: never logged or kept.
	Parameters json.RawMessage `json:"-"`
}

// AttachmentStatus is where the attached volume shows up on the host.
type AttachmentStatus struct {
	Device string `json:"device"` // a stable path under its Provider's devicePrefixes (DeviceUnder)
}

// VolumeRef names a volume to delete.
type VolumeRef struct {
	Class  string `json:"class"`
	Handle string `json:"handle"`
	// Parameters are the StorageClass's, JSON, secrets resolved in them: never logged or kept.
	Parameters json.RawMessage `json:"-"`
}

// NodeMount is a volume of a mount-reach class on one host: the node side mounts it at Path, or
// unmounts what is at Path.
type NodeMount struct {
	Class  string `json:"class"`
	Handle string `json:"handle"` // from EnsureVolume
	ID     string `json:"id"`     // the silo's UID and the volume's name
	Path   string `json:"path"`   // where on the host: kevasod made its parent
	// Parameters are the StorageClass's, JSON, secrets resolved in them: never logged or kept.
	Parameters json.RawMessage `json:"-"`
}

// Controller is KSI's controller side.
type Controller interface {
	StorageClasses(ctx context.Context) ([]Class, error)
	EnsureVolume(ctx context.Context, v Volume) (VolumeStatus, error)
	AttachVolume(ctx context.Context, a Attachment) (AttachmentStatus, error)
	DetachVolume(ctx context.Context, a Attachment) error
	DeleteVolume(ctx context.Context, ref VolumeRef) error
	// GetVolume only reads: the volume's status as the provider has it, driver.ErrNotFound when
	// its data is gone. It never creates one. A side built before it answers driver.ErrUnsupported.
	GetVolume(ctx context.Context, ref VolumeRef) (VolumeStatus, error)
	// ExpandVolume grows the volume to at least sizeBytes (a claim grown, its class allowing it).
	// Idempotent: one already that big answers its size. It never shrinks one and never creates one
	// (driver.ErrNotFound when its data is gone); driver.ErrInProgress while it grows. A side built
	// before it answers driver.ErrUnsupported.
	ExpandVolume(ctx context.Context, ref VolumeRef, sizeBytes int64) (ExpandStatus, error)
}

// ExpandStatus is a volume after ExpandVolume: its size (at least what was asked; 0 when it has no
// size of its own, a folder, and core records the size asked), and whether the filesystem on it
// must be grown on the host it is attached to (NodeExpansion: a device Kevaso formatted; a mount
// class's filesystem is the provider's, and says false).
type ExpandStatus struct {
	SizeBytes     int64 `json:"sizeBytes"`
	NodeExpansion bool  `json:"nodeExpansion,omitempty"`
}

// Node is KSI's node side, on each worker. Both calls are idempotent: mounting what is mounted
// there already, or unmounting what isn't, is done.
type Node interface {
	MountClasses(ctx context.Context) ([]Class, error)
	MountVolume(ctx context.Context, m NodeMount) error
	UnmountVolume(ctx context.Context, m NodeMount) error
}

// ── wire ──

func classesTo(cs []Class) []*pb.Class {
	out := make([]*pb.Class, 0, len(cs))
	for _, c := range cs {
		out = append(out, &pb.Class{Name: c.Name, Description: c.Description, OwnHostsOnly: c.OwnHostsOnly, Topology: c.Topology, Reach: c.Reach})
	}
	return out
}

func classesFrom(cs []*pb.Class) []Class {
	out := make([]Class, 0, len(cs))
	for _, c := range cs {
		out = append(out, Class{Name: c.GetName(), Description: c.GetDescription(), OwnHostsOnly: c.GetOwnHostsOnly(), Topology: c.GetTopology(), Reach: c.GetReach()})
	}
	return out
}

func attachmentFrom(m *pb.Attachment) Attachment {
	return Attachment{Class: m.GetClass(), Handle: m.GetHandle(), Host: khi.InfoFrom(m.GetHost()), Parameters: m.GetParameters()}
}

func attachmentTo(a Attachment) *pb.Attachment {
	return &pb.Attachment{Class: a.Class, Handle: a.Handle, Host: khi.InfoTo(a.Host), Parameters: a.Parameters}
}

func mountFrom(m *pb.NodeMount) NodeMount {
	return NodeMount{Class: m.GetClass(), Handle: m.GetHandle(), ID: m.GetId(), Path: m.GetPath(), Parameters: m.GetParameters()}
}

func mountTo(m NodeMount) *pb.NodeMount {
	return &pb.NodeMount{Class: m.Class, Handle: m.Handle, Id: m.ID, Path: m.Path, Parameters: m.Parameters}
}

type controllerServer struct {
	pb.UnimplementedControllerServer
	c Controller
}

func (s controllerServer) GetInfo(ctx context.Context, _ *pb.GetInfoRequest) (*pb.StorageInfo, error) {
	cs, err := s.c.StorageClasses(ctx)
	if err != nil {
		return nil, driver.ToStatus(err)
	}
	return &pb.StorageInfo{Classes: classesTo(cs)}, nil
}

func (s controllerServer) EnsureVolume(ctx context.Context, r *pb.Volume) (*pb.VolumeStatus, error) {
	st, err := s.c.EnsureVolume(ctx, Volume{Class: r.GetClass(), ID: r.GetId(), Name: r.GetName(), SizeBytes: r.GetSizeBytes(), Region: r.GetRegion(),
		Parameters: r.GetParameters()})
	if err != nil {
		return nil, driver.ToStatus(err)
	}
	return &pb.VolumeStatus{Handle: st.Handle, Region: st.Region, SizeBytes: st.SizeBytes, SizeEnforced: st.SizeEnforced}, nil
}

func (s controllerServer) AttachVolume(ctx context.Context, r *pb.Attachment) (*pb.AttachmentStatus, error) {
	st, err := s.c.AttachVolume(ctx, attachmentFrom(r))
	if err != nil {
		return nil, driver.ToStatus(err)
	}
	return &pb.AttachmentStatus{Device: st.Device}, nil
}

func (s controllerServer) DetachVolume(ctx context.Context, r *pb.Attachment) (*pb.DetachVolumeResponse, error) {
	return &pb.DetachVolumeResponse{}, driver.ToStatus(s.c.DetachVolume(ctx, attachmentFrom(r)))
}

func (s controllerServer) DeleteVolume(ctx context.Context, r *pb.VolumeRef) (*pb.DeleteVolumeResponse, error) {
	return &pb.DeleteVolumeResponse{}, driver.ToStatus(s.c.DeleteVolume(ctx, VolumeRef{Class: r.GetClass(), Handle: r.GetHandle(),
		Parameters: r.GetParameters()}))
}

func (s controllerServer) GetVolume(ctx context.Context, r *pb.VolumeRef) (*pb.VolumeStatus, error) {
	st, err := s.c.GetVolume(ctx, VolumeRef{Class: r.GetClass(), Handle: r.GetHandle(), Parameters: r.GetParameters()})
	if err != nil {
		return nil, driver.ToStatus(err)
	}
	return &pb.VolumeStatus{Handle: st.Handle, Region: st.Region, SizeBytes: st.SizeBytes, SizeEnforced: st.SizeEnforced}, nil
}

func (s controllerServer) ExpandVolume(ctx context.Context, r *pb.ExpandVolumeRequest) (*pb.ExpandVolumeResponse, error) {
	ref := r.GetRef()
	st, err := s.c.ExpandVolume(ctx, VolumeRef{Class: ref.GetClass(), Handle: ref.GetHandle(), Parameters: ref.GetParameters()}, r.GetSizeBytes())
	if err != nil {
		return nil, driver.ToStatus(err)
	}
	return &pb.ExpandVolumeResponse{SizeBytes: st.SizeBytes, NodeExpansion: st.NodeExpansion}, nil
}

type nodeServer struct {
	pb.UnimplementedNodeServer
	n Node
}

func (s nodeServer) GetInfo(ctx context.Context, _ *pb.GetInfoRequest) (*pb.StorageInfo, error) {
	cs, err := s.n.MountClasses(ctx)
	if err != nil {
		return nil, driver.ToStatus(err)
	}
	return &pb.StorageInfo{Classes: classesTo(cs)}, nil
}

func (s nodeServer) NodeMountVolume(ctx context.Context, r *pb.NodeMount) (*pb.NodeMountResponse, error) {
	return &pb.NodeMountResponse{}, driver.ToStatus(s.n.MountVolume(ctx, mountFrom(r)))
}

func (s nodeServer) NodeUnmountVolume(ctx context.Context, r *pb.NodeMount) (*pb.NodeUnmountResponse, error) {
	return &pb.NodeUnmountResponse{}, driver.ToStatus(s.n.UnmountVolume(ctx, mountFrom(r)))
}

// ControllerService is c as a side's KSI controller service.
func ControllerService(c Controller) driver.Service {
	return driver.Service{Interface: driver.KSI, Register: func(g *grpc.Server) { pb.RegisterControllerServer(g, controllerServer{c: c}) }}
}

// NodeService is n as a side's KSI node service.
func NodeService(n Node) driver.Service {
	return driver.Service{Interface: driver.KSINode, Register: func(g *grpc.Server) { pb.RegisterNodeServer(g, nodeServer{n: n}) }}
}

// ControllerClient calls a side's KSI controller.
type ControllerClient struct{ c pb.ControllerClient }

// NewControllerClient is a KSI controller client on conn.
func NewControllerClient(conn grpc.ClientConnInterface) *ControllerClient {
	return &ControllerClient{c: pb.NewControllerClient(conn)}
}

// StorageClasses implements Controller.
func (c *ControllerClient) StorageClasses(ctx context.Context) ([]Class, error) {
	r, err := c.c.GetInfo(ctx, &pb.GetInfoRequest{})
	if err != nil {
		return nil, driver.FromStatus(err)
	}
	return classesFrom(r.GetClasses()), nil
}

// EnsureVolume implements Controller.
func (c *ControllerClient) EnsureVolume(ctx context.Context, v Volume) (VolumeStatus, error) {
	r, err := c.c.EnsureVolume(ctx, &pb.Volume{Class: v.Class, Id: v.ID, Name: v.Name, SizeBytes: v.SizeBytes, Region: v.Region,
		Parameters: v.Parameters})
	if err != nil {
		return VolumeStatus{}, driver.FromStatus(err)
	}
	return VolumeStatus{Handle: r.GetHandle(), Region: r.GetRegion(), SizeBytes: r.GetSizeBytes(), SizeEnforced: r.GetSizeEnforced()}, nil
}

// AttachVolume implements Controller.
func (c *ControllerClient) AttachVolume(ctx context.Context, a Attachment) (AttachmentStatus, error) {
	r, err := c.c.AttachVolume(ctx, attachmentTo(a))
	if err != nil {
		return AttachmentStatus{}, driver.FromStatus(err)
	}
	return AttachmentStatus{Device: r.GetDevice()}, nil
}

// DetachVolume implements Controller.
func (c *ControllerClient) DetachVolume(ctx context.Context, a Attachment) error {
	_, err := c.c.DetachVolume(ctx, attachmentTo(a))
	return driver.FromStatus(err)
}

// DeleteVolume implements Controller.
func (c *ControllerClient) DeleteVolume(ctx context.Context, ref VolumeRef) error {
	_, err := c.c.DeleteVolume(ctx, &pb.VolumeRef{Class: ref.Class, Handle: ref.Handle, Parameters: ref.Parameters})
	return driver.FromStatus(err)
}

// GetVolume implements Controller.
func (c *ControllerClient) GetVolume(ctx context.Context, ref VolumeRef) (VolumeStatus, error) {
	r, err := c.c.GetVolume(ctx, &pb.VolumeRef{Class: ref.Class, Handle: ref.Handle, Parameters: ref.Parameters})
	if err != nil {
		return VolumeStatus{}, driver.FromStatus(err)
	}
	return VolumeStatus{Handle: r.GetHandle(), Region: r.GetRegion(), SizeBytes: r.GetSizeBytes(), SizeEnforced: r.GetSizeEnforced()}, nil
}

// ExpandVolume implements Controller.
func (c *ControllerClient) ExpandVolume(ctx context.Context, ref VolumeRef, sizeBytes int64) (ExpandStatus, error) {
	r, err := c.c.ExpandVolume(ctx, &pb.ExpandVolumeRequest{Ref: &pb.VolumeRef{Class: ref.Class, Handle: ref.Handle, Parameters: ref.Parameters}, SizeBytes: sizeBytes})
	if err != nil {
		return ExpandStatus{}, driver.FromStatus(err)
	}
	return ExpandStatus{SizeBytes: r.GetSizeBytes(), NodeExpansion: r.GetNodeExpansion()}, nil
}

// NodeClient calls a side's KSI node service.
type NodeClient struct{ c pb.NodeClient }

// NewNodeClient is a KSI node client on conn.
func NewNodeClient(conn grpc.ClientConnInterface) *NodeClient {
	return &NodeClient{c: pb.NewNodeClient(conn)}
}

// MountClasses implements Node.
func (c *NodeClient) MountClasses(ctx context.Context) ([]Class, error) {
	r, err := c.c.GetInfo(ctx, &pb.GetInfoRequest{})
	if err != nil {
		return nil, driver.FromStatus(err)
	}
	return classesFrom(r.GetClasses()), nil
}

// MountVolume implements Node.
func (c *NodeClient) MountVolume(ctx context.Context, m NodeMount) error {
	_, err := c.c.NodeMountVolume(ctx, mountTo(m))
	return driver.FromStatus(err)
}

// UnmountVolume implements Node.
func (c *NodeClient) UnmountVolume(ctx context.Context, m NodeMount) error {
	_, err := c.c.NodeUnmountVolume(ctx, mountTo(m))
	return driver.FromStatus(err)
}

var (
	_ Controller = (*ControllerClient)(nil)
	_ Node       = (*NodeClient)(nil)
)

// Params decodes a call's parameters into v (a pointer to the driver's own type), refusing a field
// v doesn't have: a typo in a StorageClass would otherwise be a default silently taken. None (the
// class has no parameters): v is left as it is.
func Params(raw json.RawMessage, v any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("the StorageClass's parameters: %w", err)
	}
	return nil
}
