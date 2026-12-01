// Package driver is what every driver of Kevaso's interfaces shares (tools-and-extensions,
// "Interfaces, drivers and providers"; brainstorm §6): registration on a unix socket, errors, and
// serving. A provider's side (node or controller) is one process serving, on one socket, the
// registration service and every interface it implements (sdk/khi, ksi, klbi, kai, kdi). kevasod
// connects, asks GetInfo, answers NotifyRegistrationStatus, and from then on calls the interfaces.
// A driver never talks to the Kevaso API (rule 1).
package driver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	pb "kevaso.com/core/sdk/driver/driverpb"
)

// The interfaces a provider's side can implement, by the name GetInfo says.
const (
	KHI     = "khi"      // hosts: which machines are the provider's (controller side)
	KSI     = "ksi"      // storage, controller side
	KSINode = "ksi.node" // storage, node side (mount-reach classes)
	KLBI    = "klbi"     // load balancers (controller side)
	KAI     = "kai"      // addresses, controller side
	KAINode = "kai.node" // address announcement, node side
	KDI     = "kdi"      // DNS (controller side)
)

// V1 is the only version of each interface so far.
const V1 = "v1"

// Dir is where providers' sides put their sockets: Dir/PROVIDER/node.sock and controller.sock. Not
// under /run/kevaso (the agent's secrets and admin socket, root's alone): a side runs as a dynamic
// user by default and must reach its own folder (systemd's RuntimeDirectory, made for it).
const Dir = "/run/kevaso-providers"

// The sockets of a provider's two sides, in Dir/PROVIDER.
const (
	NodeSocket       = "node.sock"
	ControllerSocket = "controller.sock"
)

// Errors a driver answers with; a client returns errors that match them with errors.Is.
var (
	// ErrInProgress: started, not done yet; call again later.
	ErrInProgress = errors.New("in progress")
	// ErrNotFound: no such thing (deleting it is then done).
	ErrNotFound = errors.New("not found")
	// ErrUnsupported: the driver doesn't serve that (class, interface).
	ErrUnsupported = errors.New("unsupported")
	// ErrConflict: someone else's (a DNS record set with another owner, an address in use).
	ErrConflict = errors.New("conflict")
)

// ToStatus is err as a gRPC status, as CSI uses them.
func ToStatus(err error) error {
	if err == nil {
		return nil
	}
	code := codes.Unknown
	switch {
	case errors.Is(err, ErrNotFound):
		code = codes.NotFound
	case errors.Is(err, ErrUnsupported):
		code = codes.Unimplemented
	case errors.Is(err, ErrConflict):
		code = codes.FailedPrecondition
	case errors.Is(err, ErrInProgress):
		code = codes.Aborted
	case errors.Is(err, context.DeadlineExceeded):
		code = codes.DeadlineExceeded
	case errors.Is(err, context.Canceled):
		code = codes.Canceled
	}
	return status.Error(code, err.Error())
}

// FromStatus is a gRPC status as the error it carries (one of the sentinels when it is one).
func FromStatus(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	var sentinel error
	switch st.Code() {
	case codes.NotFound:
		sentinel = ErrNotFound
	case codes.Unimplemented:
		sentinel = ErrUnsupported
	case codes.FailedPrecondition:
		sentinel = ErrConflict
	case codes.Aborted:
		sentinel = ErrInProgress
	default:
		return errors.New(st.Message())
	}
	msg := st.Message()
	if msg == sentinel.Error() {
		return sentinel
	}
	if suf := ": " + sentinel.Error(); len(msg) >= len(suf) && msg[len(msg)-len(suf):] == suf {
		msg = msg[:len(msg)-len(suf)]
	}
	return fmt.Errorf("%s: %w", msg, sentinel)
}

// Info is what a side says it is in GetInfo.
type Info struct {
	Name       string // the provider's name, e.g. linode
	Version    string
	Interfaces map[string][]string // interface → the versions it speaks
}

// Service is one interface a side serves: its name and how it registers on a gRPC server.
type Service struct {
	Interface string
	Versions  []string // default V1
	Register  func(*grpc.Server)
}

// Side is one provider side: its name and version, and the interfaces it serves.
type Side struct {
	Name     string
	Version  string
	Services []Service
	// OnRegistration hears kevasod's answer (accepted, or why not): optional.
	OnRegistration func(accepted bool, why string, versions map[string]string)
}

type registration struct {
	pb.UnimplementedRegistrationServer
	side *Side
	mu   sync.Mutex
}

func (r *registration) GetInfo(context.Context, *pb.GetInfoRequest) (*pb.DriverInfo, error) {
	out := &pb.DriverInfo{Name: r.side.Name, Version: r.side.Version}
	for _, s := range r.side.Services {
		v := s.Versions
		if len(v) == 0 {
			v = []string{V1}
		}
		out.Interfaces = append(out.Interfaces, &pb.Interface{Name: s.Interface, Versions: v})
	}
	return out, nil
}

func (r *registration) NotifyRegistrationStatus(_ context.Context, st *pb.RegistrationStatus) (*pb.RegistrationStatusResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.side.OnRegistration != nil {
		r.side.OnRegistration(st.GetAccepted(), st.GetError(), st.GetVersions())
	}
	return &pb.RegistrationStatusResponse{}, nil
}

// Server is a gRPC server with the side's registration, its interfaces and the standard health
// service.
func Server(s *Side) *grpc.Server {
	g := grpc.NewServer()
	pb.RegisterRegistrationServer(g, &registration{side: s})
	for _, svc := range s.Services {
		svc.Register(g)
	}
	healthpb.RegisterHealthServer(g, health.NewServer())
	return g
}

// Serve serves the side on the unix socket at path (replacing a stale one) until ctx ends. The
// socket is 0660: kevasod runs as root; nobody else needs it.
func Serve(ctx context.Context, path string, s *Side) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = l.Close()
		return err
	}
	g := Server(s)
	go func() {
		<-ctx.Done()
		g.GracefulStop()
	}()
	if err := g.Serve(l); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return err
	}
	return nil
}

// Dial is a connection to the side at socket. Connecting is lazy: the first call connects.
func Dial(socket string) *grpc.ClientConn {
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil { // only for a malformed target, which "unix://PATH" never is
		panic(err)
	}
	return conn
}

// DialWith is a connection made by dial (the leader reaching a worker's side through its tunnel).
func DialWith(target string, dial func(ctx context.Context) (net.Conn, error)) *grpc.ClientConn {
	conn, err := grpc.NewClient("passthrough:///"+target, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return dial(ctx) }))
	if err != nil {
		panic(err)
	}
	return conn
}

// Registrar is kevasod's side of registration on one connection.
type Registrar struct {
	c      pb.RegistrationClient
	health healthpb.HealthClient
}

// NewRegistrar is a Registrar on conn.
func NewRegistrar(conn grpc.ClientConnInterface) *Registrar {
	return &Registrar{c: pb.NewRegistrationClient(conn), health: healthpb.NewHealthClient(conn)}
}

// GetInfo asks the side what it is.
func (r *Registrar) GetInfo(ctx context.Context) (Info, error) {
	in, err := r.c.GetInfo(ctx, &pb.GetInfoRequest{})
	if err != nil {
		return Info{}, FromStatus(err)
	}
	out := Info{Name: in.GetName(), Version: in.GetVersion(), Interfaces: map[string][]string{}}
	for _, i := range in.GetInterfaces() {
		out.Interfaces[i.GetName()] = i.GetVersions()
	}
	return out, nil
}

// Notify answers the side's registration.
func (r *Registrar) Notify(ctx context.Context, accepted bool, why string, versions map[string]string) error {
	_, err := r.c.NotifyRegistrationStatus(ctx, &pb.RegistrationStatus{Accepted: accepted, Error: why, Versions: versions})
	return FromStatus(err)
}

// Healthy asks the side's standard health service.
func (r *Registrar) Healthy(ctx context.Context) error {
	resp, err := r.health.Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		return err
	}
	if resp.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		return fmt.Errorf("not serving: %s", resp.GetStatus())
	}
	return nil
}

// Negotiate picks, for each interface the side offers, the highest version kevasod speaks too
// (ours: interface → the versions it speaks). refused names what it offers that we speak none of.
func Negotiate(offered map[string][]string, ours map[string][]string) (picked map[string]string, refused []string) {
	picked = map[string]string{}
	for name, vs := range offered {
		best := ""
		for _, v := range vs {
			for _, o := range ours[name] {
				if v == o && v > best {
					best = v
				}
			}
		}
		if best == "" {
			refused = append(refused, name)
			continue
		}
		picked[name] = best
	}
	sort.Strings(refused)
	return picked, refused
}
