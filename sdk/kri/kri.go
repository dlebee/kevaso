// Package kri is the runtime interface: what every silo runtime (cloud-hypervisor, openshell,
// docker, podman, openshell-container) implements, so the worker agent drives them all the same way.
//
// Every operation is idempotent and keyed by ID: the agent reconciles towards what the API says,
// and may repeat any call after a crash or restart. A runtime reports its capabilities so admission
// and the scheduler never guess what it can do (design §6).
package kri

import (
	"context"
	"errors"
	"io"
	"strings"
)

// ID names a silo on this host. UID makes a deleted and re-created silo a different one.
type ID struct {
	Namespace string
	Name      string
	UID       string
}

func (id ID) String() string { return id.Namespace + "/" + id.Name }

// Capabilities is what a runtime can do (design §6, "Rules that follow").
type Capabilities struct {
	Isolation       string // vm | container
	Network         string // nic | proxy | netns
	UDP             bool
	InboundServices bool
	Persistence     string // disk | volume
	Injection       bool   // injects credentials outside the silo itself (OpenShell: its providers)
	Exec            bool
	// EnvOutsideEngine: env secrets reach the silo's process without the engine keeping their
	// values in its records (a container runtime with Kevaso's OCI runtime in front of the real
	// one, ADR 0009 addendum). Known once the runtime is installed.
	EnvOutsideEngine bool
	// MaxSilos is how many silos of this runtime one host can run at once (0: no limit the
	// runtime knows of). tart: Apple lets a Mac run two macOS guests. The worker reports it on
	// the Host and the scheduler never places more.
	MaxSilos int
}

// Info identifies a runtime.
type Info struct {
	Name         string // e.g. cloud-hypervisor
	Version      string
	Capabilities Capabilities
}

// VCPUs is CPUMilli thousandths of a CPU as whole vCPUs, rounded up (a VM can't have half of
// one); 0 for 0.
func VCPUs(milli int64) int {
	return int((milli + 999) / 1000)
}

// Spec is what to create.
type Spec struct {
	ID    ID
	Image string
	// CPUMilli and Memory are the silo's size, from its resources: a virtual machine's (its
	// requests: the runtime makes it CPUMilli rounded up to whole vCPUs, VCPUs) or a container's
	// cap (its limits: a CPU quota of CPUMilli thousandths, a memory maximum). 0: none (a
	// container with no limit).
	CPUMilli int64
	Memory   int64 // bytes
	// MemoryMax is the most a VM's memory may grow to while it runs (its limits.memory: dynamic
	// memory, on a MemoryResizer), in bytes. 0, or not above Memory: it stays Memory.
	MemoryMax int64
	DiskBytes int64
	Volumes   []Volume
	Command   []string // containers: the main process (empty: the image's)
	// DiskHostPath, if set, is a folder on the host (a mount class's volume, already mounted) that
	// keeps a VM's own disk as an image file instead of host-local storage, so the disk moves with
	// the silo. Only one host has it mounted at a time; the runtime reuses an image already there.
	DiskHostPath string
	// GuestHostKey, if set, is the guest SSH host key (an authorized_keys line) the silo
	// reports. When the travelling disk is already there, the runtime pins this key instead
	// of generating one, so it trusts the key the guest has.
	GuestHostKey string
	// Reset is the silo's spec.reset when this call is a reset (`kvo reset` sets it; the agent
	// compares it with status.image.reset). Empty on a create. A runtime that remembers a reset
	// under way binds that memory to this request.
	Reset string
	// Subnet6 and Gateway6 are IPv6 at the edge (the IPv6 effort; the mesh stays IPv4): the
	// host's IPv6 silo subnet, a /64 of the cluster's ULA ("fdXX:XXXX:XXXX:N::/64"), and the
	// host's address in it on the bridge (the subnet's ::1): the silo's IPv6 default route.
	// Empty: this silo gets no IPv6. A runtime on the silo bridge gives the silo the address of
	// Subnet6 with its IPv4 address's host part (10.64.3.17 in 10.64.3.0/24 → …:3::11; core's
	// mesh.SiloIPv6), keeps it in its state file as "ip6" beside "ip" (the worker binds the
	// silo's port to it), and reports it in Status.Address6. Other runtimes ignore them.
	Subnet6  string
	Gateway6 string
}

// Volume is extra storage mounted in the silo.
type Volume struct {
	Name      string
	MountPath string
	SizeBytes int64
	// HostPath, if set, is a folder on the host that already holds the volume (a provider's block
	// volume, mounted by the agent): the runtime binds it instead of making storage of its own.
	HostPath string
	// ID, when HostPath is empty, is the local Volume's name (class local: the host's own disk).
	// The runtime keeps its storage under that name, made on first use and kept as it is after:
	// it is the Volume's, not the silo's, so deleting the silo never removes it (LocalVolumes).
	ID string
}

// LocalVolumes is a runtime that keeps local Volumes' storage on this host (Volume.ID). List
// says which it holds (every one, whichever silo used it); Delete removes one, which no silo of
// this host uses any more (the agent makes sure): the Volume itself is being deleted.
type LocalVolumes interface {
	ListLocalVolumes(ctx context.Context) ([]string, error)
	DeleteLocalVolume(ctx context.Context, id string) error
}

// VolumeSetter is a runtime whose silos' volumes are fixed while they run (a VM's disks and shares
// are set when its VMM starts; no hot-add). SetVolumes makes a silo's volumes vols for its next
// start: if it's running with others it changes nothing and says restart (the agent stops it and
// calls again); stopped or created, it applies them (restart false). Unchanged volumes: no work.
type VolumeSetter interface {
	SetVolumes(ctx context.Context, id ID, vols []Volume) (restart bool, err error)
}

// GuestVolumes is a runtime whose volumes the silo's own system mounts (a VM's guest: its disks and
// virtiofs shares at their mount paths, and again at every boot). The agent calls it once the silo
// runs, before its secrets are written and its init steps run; it is idempotent.
type GuestVolumes interface {
	MountGuestVolumes(ctx context.Context, id ID) error
}

// GuestHostKeySource is a runtime that pins a guest SSH host key and can say which one.
type GuestHostKeySource interface {
	GuestHostKey(id ID) (string, bool)
}

// GuestHostKeySetter replaces the key a host trusts for a guest whose disk travelled, without
// touching that disk. A host-local disk is left as it is.
type GuestHostKeySetter interface {
	SetGuestHostKey(ctx context.Context, id ID, pub string) error
}

// LocalVolumeGrower is a LocalVolumes runtime that grows a local Volume's storage to at least
// sizeBytes (its claim grew), never shrinking it. usable is what the silo using it can use now: the
// new size, or, where the silo's own system must grow its filesystem and only does so at its next
// boot (a VM's guest), the size it had when it last started.
type LocalVolumeGrower interface {
	GrowLocalVolume(ctx context.Context, id string, sizeBytes int64) (usable int64, err error)
}

// HostStorage is a runtime that can say whether a copy holds a disk of its own on this host (a
// root logical volume; local Volumes are not the copy's: LocalVolumes).
type HostStorage interface {
	HasHostStorage(ctx context.Context, id ID) (bool, error)
}

// InitStep is one init step (design §0.2): a script run by a shell or any interpreter.
type InitStep struct {
	Name  string
	Shell string // default sh
	Run   string
}

// InitContainers is a runtime that runs a silo's init steps before its main process starts, each
// in a container of its own from the silo's image, with its network and volumes (design §0.2:
// containers map init to init containers). Runtimes without it run steps through Exec once running.
type InitContainers interface {
	RunInit(ctx context.Context, id ID, step InitStep, out io.Writer) (exitCode int, err error)
}

// HostSecrets is a runtime whose silos get their file and env secrets from the host with nothing
// written into them (containers, ADR 0009 addendum: files from a tmpfs of the host's, mounted
// read-only; variables in the engine's own config), instead of the agent writing them in through
// Exec. The agent calls SetSecrets before the silo starts (before its init containers too) and
// again whenever what it receives changes; Stop and Kill take the values out of the host's memory
// where the runtime can (the next start gets them again), Delete removes everything.
//
// A file changes in place while the silo runs. pending says what waits for its next start: an
// environment variable (a running process's environment can't be changed), or a file in a folder
// the running silo doesn't have mounted yet. "" when nothing waits.
type HostSecrets interface {
	SetSecrets(ctx context.Context, id ID, s Secrets) (pending string, err error)
}

// LocalAddress is a runtime whose silos have an address only this host sees them by (a macOS
// guest on the Mac's own NAT, which is no cluster address and is never reported): the agent's
// local endpoint knows the silo by it. "" when it has none yet.
type LocalAddress interface {
	LocalAddress(ctx context.Context, id ID) (string, error)
}

// CreateEnv is a runtime whose silos get their env secrets only when the runtime makes them
// (OpenShell: a sandbox's environment is set at create and never changed after). The agent calls
// StageEnv before every Start and whenever the values change; the runtime keeps them in memory
// only, until it makes the silo. A silo already made keeps what it was made with: pending then
// says which variables wait, until a reset makes it again. "" when nothing waits.
type CreateEnv interface {
	StageEnv(ctx context.Context, id ID, env []SecretEnv) (pending string, err error)
}

// EnvPath is a HostSecrets runtime that says how a silo's env secrets reach it: InEngine true when
// the engine keeps their values in its records (inspect, its state on disk), with why.
type EnvPath interface {
	EnvInEngine(id ID) (inEngine bool, why string)
}

// Secrets are a silo's file, once and env deliveries, with their values.
type Secrets struct {
	Files []SecretFile
	Env   []SecretEnv
	// TrustCAs are CAs the silo trusts on top of the host's (PEM; the silo's intercept CAs,
	// deliver: intercept): its CA bundle changes in place, with no restart.
	TrustCAs []byte
}

// SecretFile is one secret as a file in the silo, owned by root.
type SecretFile struct {
	Secret  string
	Path    string // absolute, under /run/
	Mode    uint32 // e.g. 0o400
	Value   []byte
	Version int64
	// Once: written once per start and removed after its first read (deliver: once). A start
	// writes it again; a rotation does not.
	Once bool
}

// SecretEnv is one secret as an environment variable of the silo's command.
type SecretEnv struct {
	Secret  string
	Name    string
	Value   []byte
	Version int64
}

// State is where a silo is on this host.
type State string

const (
	Absent  State = "Absent"  // not on this host
	Created State = "Created" // exists, not running
	Running State = "Running"
	Stopped State = "Stopped"
	Failed  State = "Failed"
)

// Status is a silo's state on this host.
type Status struct {
	State   State
	Address string // private address, if it has one
	// Address6 is its IPv6 address, if it has one (Spec.Subnet6): status.siloIPv6.
	Address6 string
	Message  string
}

// ExecRequest runs a command inside a silo.
type ExecRequest struct {
	Command []string // argv; run directly, not through a shell
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	// TTY, if set, runs the command on a terminal: Stdout gets everything it prints, Stderr isn't
	// used, and the window follows TTY.Resize. Runtimes that can't make one return ErrNoTTY.
	TTY *TTY
}

// ErrNotFound: the silo isn't on this host.
var ErrNotFound = errors.New("silo not found on this host")

// Runtime is the interface every runtime implements.
type Runtime interface {
	Info() Info
	// Create makes the silo (disk, network, VM or container) without starting it. Creating one
	// that already exists with the same ID is a no-op.
	Create(ctx context.Context, spec Spec) error
	// Start starts a created or stopped silo; starting a running one is a no-op.
	Start(ctx context.Context, id ID) error
	// Stop stops it, keeping its disk; stopping a stopped one is a no-op.
	Stop(ctx context.Context, id ID) error
	// Delete removes it and everything it owns on this host; deleting an absent one is a no-op.
	Delete(ctx context.Context, id ID) error
	// Status reports it (State Absent if it isn't on this host).
	Status(ctx context.Context, id ID) (Status, error)
	// List returns every silo this runtime has on this host.
	List(ctx context.Context) ([]ID, error)
	// Exec runs a command inside a running silo and returns its exit code. ErrNotFound if absent.
	// When ctx is cancelled (the client went away) Exec stops the command inside the silo, not
	// only the runtime's own client, before it returns.
	Exec(ctx context.Context, id ID, req ExecRequest) (int, error)
}

// Killer is a runtime that can stop a silo at once, with no graceful shutdown (SIGKILL, not a stop
// with a grace period): what a fence does, since the silo is about to be started elsewhere and a
// clean shutdown isn't worth eating into that margin. Killing a stopped or absent one is a no-op.
type Killer interface {
	Kill(ctx context.Context, id ID) error
}

// Kill stops a silo at once where the runtime can (Killer), else as gracefully as Stop does.
func Kill(ctx context.Context, rt Runtime, id ID) error {
	if k, ok := rt.(Killer); ok {
		return k.Kill(ctx, id)
	}
	return rt.Stop(ctx, id)
}

// Resetter is a runtime that can put a silo back onto an image (design §0.2, `kvo reset`): a
// fresh disk or container from spec.Image, with the same ID and private address, and its volumes
// kept. The silo is stopped first (the agent stops it; Reset makes sure) and left Created. Every
// built-in runtime has it.
type Resetter interface {
	Reset(ctx context.Context, spec Spec) error
}

// ParseDiskImage reads a disk image reference (URL#sha256=HEX, as an Image version's disk reaches
// a VM runtime).
func ParseDiskImage(ref string) (url, sha256 string, ok bool) {
	i := strings.LastIndex(ref, "#sha256=")
	if i < 0 || !strings.HasPrefix(ref, "https://") {
		return "", "", false
	}
	return ref[:i], ref[i+len("#sha256="):], true
}

// Policied is a runtime that enforces a silo's egress itself (OpenShell: its policy engine),
// instead of the host's firewall and egress gate.
type Policied interface {
	// SetPolicy makes the silo's policy exactly p. Idempotent: unchanged policy, no work.
	SetPolicy(ctx context.Context, id ID, p Policy) error
}

// PolicyStager is a Policied runtime that can write a silo's policy before its sandbox exists.
// The next create uses that file, so the sandbox is born with those rules. Writing the file does
// not mean a sandbox that already exists is enforcing it.
type PolicyStager interface {
	StagePolicy(ctx context.Context, id ID, p Policy) error
}

// Policy is what a silo may reach outside the cluster, and the credentials injected on the way.
// Rules are the silo's OpenShellPolicies, rendered after the egress endpoints.
type Policy struct {
	Egress      []Endpoint
	Credentials []Credential
	Rules       []NetworkRule
}

// NetworkRule is one OpenShell network policy, already named so it cannot collide with the kv_N
// egress rules. Empty Binaries means every program.
type NetworkRule struct {
	Name      string
	Endpoints []RuleEndpoint
	Binaries  []string
}

// RuleEndpoint is one destination of a NetworkRule. Empty Protocol, Path and Access are omitted
// from the policy file.
type RuleEndpoint struct {
	Host     string
	Port     int
	Protocol string
	Path     string
	Access   string
}

// Endpoint is one destination: a host name ("api.github.com", "*.github.com") or one IPv4 address, and
// one TCP port.
type Endpoint struct {
	Host string
	Port int
}

// Credential is a secret the runtime injects for requests to Host:Port (Port 0: 443). The silo
// sees only a placeholder in Env, which its programs send in Header; the runtime swaps the real
// value in. Kevaso's own use: the silo's identity token for its host's endpoint (OpenShell).
type Credential struct {
	Name    string // the secret's name
	Env     string
	Host    string
	Port    int
	Header  string // e.g. Authorization
	Bearer  bool   // the header value is "Bearer <value>"
	Value   []byte
	Version int64
}

// MemoryResizer is a runtime that can change a running VM's memory (dynamic memory, research
// E071: cloud-hypervisor's virtio-mem). A silo made with Spec.MemoryMax above Spec.Memory boots
// at Memory and can be given anything up to MemoryMax; every boot starts at Memory again.
//
// Taking memory back is safe only down to what the guest uses: below that its guest kernel
// kills its biggest process (E071). The caller asks for no less than that.
type MemoryResizer interface {
	// MemorySize is the memory the silo's guest was last resized to (or booted with), in bytes,
	// even while its guest is still plugging or unplugging toward it. ErrNotRunning when it
	// doesn't run.
	MemorySize(ctx context.Context, id ID) (int64, error)
	// ResizeMemory gives the running guest size bytes, between Spec.Memory and Spec.MemoryMax (a
	// size outside is taken to the nearest end). The guest takes it within a few seconds.
	ResizeMemory(ctx context.Context, id ID, size int64) error
}

// Usager is a runtime that can say what a silo uses now (`kvo top`). Every built-in runtime has it,
// and the conformance suite (kritest) checks it; it is a separate interface only so a runtime
// plugin built against an older SDK still loads (its silos' usage shows "-").
//
// Usage reads counters on the host, never inside the silo: it is called for every running silo
// every sample window (15 s), so it must be cheap (a few file reads; a command only when what it
// remembers no longer holds). ErrNotFound when the silo isn't on this host; ErrNotRunning when it
// is, but nothing of it runs; ErrNoUsage (wrapped, with why) when the host can't tell.
type Usager interface {
	Usage(ctx context.Context, id ID) (Usage, error)
}

// Usage is what a running silo uses, as the host counts it.
type Usage struct {
	// CPUSeconds is the CPU time it has used, cumulative: the agent turns two readings into cores.
	CPUSeconds float64
	// Memory is what it holds of the host's memory, in bytes: a cgroup's working set (its memory
	// less inactive file cache), or a VM process's own memory where it has no cgroup of its own.
	Memory int64
	// MemoryLimit is what Memory is held to, in bytes (a container's limit, a VM's size); 0: none.
	MemoryLimit int64
	// OOMKills counts the out-of-memory kills inside it since it started (containers; 0 for VMs,
	// whose guest kernel does its own).
	OOMKills int64
	// MemoryNote, if set, says what Memory means where it isn't the silo's own use (tart: a macOS
	// guest holds all its memory, so the host sees the VM's whole size).
	MemoryNote string
}

// ErrNotRunning: the silo is on this host, but nothing of it runs, so it uses nothing.
var ErrNotRunning = errors.New("silo isn't running")

// ErrNoUsage: the host can't tell what the silo uses (a host on cgroup v1, say).
var ErrNoUsage = errors.New("usage isn't available")
