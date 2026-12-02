// Package worker is the worker component of kevasod: it installs the host's runtimes, keeps the
// worker part of its Host object up to date (component, runtime states, allocatable resources), and
// runs the agent that drives the silos placed here.
package worker

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/builtin/kri/container"
	"kevaso.com/core/builtin/kri/hostexec"
	"kevaso.com/core/builtin/kri/openshell"
	"kevaso.com/core/builtin/kri/tart"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/fence"
	"kevaso.com/core/internal/gate"
	"kevaso.com/core/internal/plugins"
	"kevaso.com/core/internal/supervisor"
	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/kri"
)

// Config configures the worker component.
type Config struct {
	HostName string
	// DetectIPv6, if set, finds the host's global IPv6 address ("" when it has none): reported as
	// spec.externalIPv6 where none is set. Nil: none detected (kevasod passes DetectIPv6).
	DetectIPv6 func(context.Context) string
	Runtimes   []string // runtimes to install, e.g. cloud-hypervisor
	// TartSoftnet starts every macOS silo behind Tart's softnet packet filter (default-deny to the
	// LAN and other silos); needs root for softnet. On by default on a Mac.
	TartSoftnet bool
	// TartUser is the Mac user tart runs as (kevasod itself runs as root there); "" is kevasod's own.
	TartUser string
	Labels   map[string]string
	DataDir  string // for the exec key
	Storage  cloudhypervisor.StorageOptions
	Clock    clock.Clock
	Log      func(string, ...any)
	// Contact is when the heartbeat last got through, and whether a fence applies here; the agent
	// fences (stops silos that may be recreated elsewhere) when it's too old. Nil: never fence.
	Contact *Contact
	// MeshSubnet: wait for the control plane to give this host its silo subnet (on the mesh) and
	// use it; without, silos use 10.64.0.0/24.
	MeshSubnet bool
	// EgressExtraCA is a PEM file the egress gate, proxy and OpenShell's proxy trust for upstream hosts, on top of the system
	// roots (a company's TLS proxy; the e2e test's stand-in internet).
	EgressExtraCA string
	// GatewayScope is how many OpenShell gateways run (host | namespace | silo; default namespace):
	// sandboxes of one gateway share its user (design §3.1).
	GatewayScope string
	// Watermark, if set, is what this worker trusts of its control plane (agent.OpenWatermark),
	// already the judge of the client's answers: while it holds, the agent and the network change
	// nothing (§0.7). Nil: nothing is judged (a system node's own worker: it is the control plane).
	Watermark *agent.Watermark
	// SiloAPI, if set, carries the silos' own requests to the cluster API (the endpoint's API
	// route): a client with no identity of this host's, so a request is the silo's token alone. A
	// system node sets it (its client is in-process, authenticated as the host by the connection
	// itself). Nil: the worker's client without its certificate (client.Anonymous).
	SiloAPI *client.Client
	// PluginsDir is where the plugins' node sides put their sockets, DIR/NAME/node.sock (default
	// driver.Dir): they mount the volumes of mount-reach storage classes (juicefs).
	PluginsDir string
	// Supervise: run the providers' sides this host is picked for (internal/supervisor); off in
	// tests that run a worker in-process.
	Supervise bool
	// System: this worker is a system node too, so it also runs controller sides placed on
	// systemNodes; ControllerRegistered then says which of their interfaces its control plane
	// registered (the leader's registry).
	System               bool
	ControllerRegistered func(provider string) map[string]string
	// InternalCA is the PEM of the CA that signs private certificates (internal-ca). Silos trust
	// it. Empty: Run fetches /internal-ca.crt. It is not the cluster CA the API client pins.
	InternalCA []byte
}

// Installer is a runtime that needs setting up on the host first.
type Installer interface {
	kri.Runtime
	Install(ctx context.Context, progress func(step string)) error
}

type chInstaller struct {
	*cloudhypervisor.Runtime
	storage cloudhypervisor.StorageOptions
}

func (c chInstaller) Install(ctx context.Context, progress func(string)) error {
	return c.Runtime.Install(ctx, c.storage, progress)
}

// Arch is this machine's CPU in `uname -m` terms.
func Arch() string {
	if runtime.GOARCH == "arm64" {
		return "aarch64"
	}
	return "x86_64"
}

// execKey loads or creates the key this host uses to run commands in its silos.
func execKey(dir string) (ssh.Signer, string, error) {
	path := filepath.Join(dir, "silo-exec_ed25519")
	if b, err := os.ReadFile(path); err == nil {
		s, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, "", err
		}
		return s, string(ssh.MarshalAuthorizedKey(s.PublicKey())), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", err
	}
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	blk, err := ssh.MarshalPrivateKey(sk, "kevasod silo exec")
	if err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(blk), 0o600); err != nil {
		return nil, "", err
	}
	s, err := ssh.NewSignerFromKey(sk)
	if err != nil {
		return nil, "", err
	}
	return s, string(ssh.MarshalAuthorizedKey(s.PublicKey())), nil
}

// NewRuntimes builds the configured runtimes.
func NewRuntimes(cfg Config) (map[string]Installer, error) {
	out := map[string]Installer{}
	for _, name := range cfg.Runtimes {
		switch name {
		case "cloud-hypervisor":
			signer, pub, err := execKey(filepath.Join(cfg.DataDir, "ssh"))
			if err != nil {
				return nil, err
			}
			out[name] = chInstaller{Runtime: &cloudhypervisor.Runtime{
				Host: cloudhypervisor.Local{}, Arch: Arch(), ExecKey: signer, ExecPub: pub, Version: cloudhypervisor.Version,
				HostName: cfg.HostName,
			}, storage: cfg.Storage}
		case "docker", "podman":
			self, _ := os.Executable()
			out[name] = &container.Runtime{Host: hostexec.Local{}, Engine: name, Self: self}
		case "openshell", "openshell-container":
			driver := openshell.DriverVM
			if name == "openshell-container" {
				driver = openshell.DriverDocker
			}
			out[name] = &openshell.Runtime{Host: openshell.Local{}, Name: name, Driver: driver, Scope: cfg.GatewayScope,
				ExtraCA: cfg.EgressExtraCA, Arch: Arch()}
		case v1.RuntimeTart:
			if runtime.GOOS != "darwin" {
				return nil, fmt.Errorf("runtime tart runs macOS silos and needs a Mac (this host is %s)", runtime.GOOS)
			}
			out[name] = &tart.Runtime{Host: tart.Local{}, StateDir: filepath.Join(cfg.DataDir, "tart"), Softnet: cfg.TartSoftnet, RunAs: cfg.TartUser}
		default:
			return nil, fmt.Errorf("runtime %q isn't available yet (cloud-hypervisor, openshell, openshell-container, tart are)", name)
		}
	}
	return out, nil
}

// Run installs the runtimes, keeps the Host's worker fields current, and runs the agent.
func Run(ctx context.Context, c *client.Client, cfg Config, rts map[string]Installer) {
	if cfg.Log == nil {
		cfg.Log = func(string, ...any) {}
	}
	if cfg.DataDir != "" {
		go KeepCertificate(ctx, c, cfg.DataDir, cfg.Log)
	}
	internal := append([]byte(nil), cfg.InternalCA...)
	if len(internal) == 0 && wantsInternalCA(rts) {
		internal = fetchInternalCA(ctx, c)
	}
	// OpenShell silos' endpoint and proxy (agent sandboxendpoint.go): on a Linux worker with a data
	// folder and an OpenShell runtime. Its CA joins what OpenShell's gateway trusts upstream.
	var sandbox *sandboxEndpoint
	if runtime.GOOS == "linux" && cfg.DataDir != "" && hasOpenShell(rts) {
		var err error
		if sandbox, err = loadSandboxEndpoint(filepath.Join(cfg.DataDir, "sandbox-endpoint"), time.Now()); err != nil {
			cfg.Log("sandbox endpoint: %v (OpenShell silos get no endpoint)", err)
		} else if err := ensureSandboxIface(); err != nil {
			cfg.Log("sandbox endpoint: %v (OpenShell silos get no endpoint)", err)
			sandbox = nil
		}
	}
	upstreamCAs := internal
	if sandbox != nil {
		upstreamCAs = append(append(slices.Clone(internal), '\n'), sandbox.caPEM...)
	}
	for _, rt := range rts {
		o, ok := rt.(*openshell.Runtime)
		if !ok || cfg.DataDir == "" {
			continue
		}
		path, err := upstreamCAFile(upstreamCADir, o.ExtraCA, upstreamCAs)
		if err != nil {
			cfg.Log("internal CA: %v", err)
			continue
		}
		if path != "" {
			o.ExtraCA = path
		}
	}
	var mu sync.Mutex
	// The host's IPv6 silo subnet, for the agent's new silos ("" while it has none): kept current
	// from each report's Host.
	var subnet6 atomic.Value
	subnet6.Store("")
	setSubnet6 := func(h *v1.Host) {
		v := ""
		if p, _, ok := SiloNetwork6(h); ok {
			v = p.String()
		}
		if old, _ := subnet6.Load().(string); old != v {
			if v == "" {
				cfg.Log("silo IPv6: none (this host is IPv4 only)")
			} else {
				cfg.Log("silo IPv6 subnet %s", v)
			}
		}
		subnet6.Store(v)
	}
	states := map[string]v1.RuntimeStatus{}
	for name, rt := range rts {
		states[name] = v1.RuntimeStatus{State: "Installing", Version: rt.Info().Version}
	}
	// The providers' node sides on this host: the storage drivers it can mount are on its Host
	// (status.mountDrivers). Mounts name a StorageClass: the registry finds its driver, and reads
	// its secret, through the API.
	nodes := &plugins.Registry{Dir: cfg.PluginsDir, Socket: driver.NodeSocket, Log: cfg.Log}
	storageClasses, providers := informer.New(c, "StorageClass"), informer.New(c, "Provider")
	go storageClasses.Run(ctx)
	go providers.Run(ctx)
	nodes.FromAPI(c, storageClasses, providers)
	if cfg.Supervise {
		hostsInf := informer.New(c, "Host")
		go hostsInf.Run(ctx)
		dir := cfg.PluginsDir
		if dir == "" {
			dir = driver.Dir
		}
		sup := &supervisor.Supervisor{Client: c, Host: cfg.HostName, Worker: true, System: cfg.System,
			Providers: providers, Hosts: hostsInf, Log: cfg.Log,
			Registered: func(name, side string) map[string]string {
				if side == v1.SideNode {
					return nodes.Interfaces(name)
				}
				if cfg.ControllerRegistered != nil {
					if d := cfg.ControllerRegistered(name); d != nil {
						return d
					}
				}
				return plugins.Probe(ctx, filepath.Join(dir, name, driver.ControllerSocket))
			}}
		go sup.Run(ctx)
	}
	report := func() {
		mu.Lock()
		snap := map[string]v1.RuntimeStatus{}
		for k, v := range states {
			snap[k] = v
		}
		mu.Unlock()
		h, err := UpdateHost(ctx, c, cfg, snap, nodes.MountDrivers())
		if err != nil && ctx.Err() == nil {
			cfg.Log("worker status: %v", err)
		}
		if h != nil {
			setSubnet6(h)
		}
	}
	// The control plane registers the Host (and, on the mesh, gives it a subnet); wait for it
	// before reporting worker fields and installing runtimes.
	// A restart while the control plane is away (K-062) doesn't wait for it: after a few tries it
	// starts from what this host kept (its last state, its subnet), and reports once it can.
	for attempt := 1; ; attempt++ {
		var h v1.Host
		err := c.Get(ctx, "Host", "", cfg.HostName, &h)
		if err == nil {
			setSubnet6(&h)
			if !cfg.MeshSubnet {
				break
			}
			if p, err := netip.ParsePrefix(h.Status.Network.SiloSubnet); err == nil {
				cloudhypervisor.SetNetwork(p)
				cfg.Log("silo subnet %s", p)
				if cfg.DataDir != "" {
					if err := keepSubnet(cfg.DataDir, p); err != nil {
						cfg.Log("keep the silo subnet: %v", err)
					}
				}
				break
			}
		} else if p, ok := keptStart(cfg.DataDir, cfg.MeshSubnet); ok && attempt >= 5 {
			if cfg.MeshSubnet {
				cloudhypervisor.SetNetwork(p)
			}
			cfg.Log("the control plane can't be reached (%v): starting from what this host kept, not waiting for it", err)
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	report()
	nodes.OnChange = func() { go report() }
	go nodes.Run(ctx)
	// The egress gate and proxy (design §8.1, E025): on a Linux worker with a data directory, with
	// each silo's intercept CAs kept there (made and removed with the silo; the agent delivers
	// them into its trust store).
	withGate := runtime.GOOS == "linux" && cfg.DataDir != ""
	proxy := &ProxyHandle{} // the egress proxy, for the sandbox endpoint, once the network runs it
	var cas *gate.SiloCAs
	var upstream *x509.CertPool
	if withGate || (runtime.GOOS == "darwin" && cfg.DataDir != "") {
		cas = &gate.SiloCAs{Dir: filepath.Join(cfg.DataDir, "intercept-ca")}
		var err error
		if upstream, err = upstreamRoots(cfg.EgressExtraCA); err != nil {
			cfg.Log("egress gate: extra CA: %v", err)
		}
	}
	for _, rt := range rts { // container silos trust the host's CAs plus the cluster's internal CA
		if cr, ok := rt.(*container.Runtime); ok {
			cr.CABundle = caBundle(internal)
		}
	}
	var networkOnce sync.Once
	var held func() bool // nil: never held
	if cfg.Watermark != nil {
		held = cfg.Watermark.Held
	}
	bindings := NewBindings() // the loaded rules', shared with the agent's local endpoint (K-079)
	stateFile := ""           // the network's last state (K-062), where the worker has a data directory
	if cfg.DataDir != "" {
		stateFile = filepath.Join(cfg.DataDir, LastStateFile)
	}
	for name, rt := range rts {
		go func(name string, rt Installer) {
			// A failed install (a download cut short, a mirror down) is tried again every minute.
			for {
				cfg.Log("installing runtime %s", name)
				st := v1.RuntimeStatus{State: "Ready", Version: rt.Info().Version, MaxSilos: rt.Info().Capabilities.MaxSilos}
				err := rt.Install(ctx, func(step string) {
					cfg.Log("runtime %s: %s", name, step)
					mu.Lock()
					states[name] = v1.RuntimeStatus{State: "Installing", Version: st.Version, Message: step}
					mu.Unlock()
					report()
				})
				if err != nil {
					cfg.Log("runtime %s: %v (trying again in a minute)", name, err)
					st.State, st.Message = "Failed", err.Error()
				} else {
					st.EnvOutsideEngine = rt.Info().Capabilities.EnvOutsideEngine
					st.Version, st.MaxSilos = rt.Info().Version, rt.Info().Capabilities.MaxSilos // known once installed (tart reads its own)
					cfg.Log("runtime %s ready", name)
					if usesBridge(rt) { // the bridge is there now: keep its firewall current (once)
						networkOnce.Do(func() {
							go RunNetworkWith(ctx, c, cfg.HostName, cfg.Log, NetworkOptions{Gate: withGate, CAs: cas, Upstream: upstream, Proxy: proxy, Held: held, StateFile: stateFile, Bindings: bindings, Announce: (&announcer{nodes: nodes, log: cfg.Log}).sync})
						})
					}
				}
				mu.Lock()
				states[name] = st
				mu.Unlock()
				report()
				if err == nil {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Minute):
				}
			}
		}(name, rt)
	}
	_, hasTart := rts[v1.RuntimeTart]
	macProxy := runtime.GOOS == "darwin" && hasTart
	if (sandbox != nil || macProxy) && !slices.ContainsFunc(slices.Collect(maps.Values(rts)), usesBridge) {
		// No silo bridge, so no network to run the egress proxy: it runs on its own, for the
		// sandbox endpoint's /proxy/HOST/….
		go RunProxyOnly(ctx, c, cfg.HostName, cfg.Log, cas, upstream, held, proxy)
	}
	go func() { // keep allocatable and runtime states fresh
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				report()
			}
		}
	}()
	runtimes := map[string]kri.Runtime{}
	for name, rt := range rts {
		runtimes[name] = rt
	}
	a := &agent.Agent{Client: c, HostName: cfg.HostName, ProvidersDir: cfg.PluginsDir, Runtimes: runtimes, Clock: cfg.Clock, Log: cfg.Log, Nodes: nodes, Watermark: cfg.Watermark, Bound: EndpointBound(macProxy, bindings),
		SiloAPI: cfg.SiloAPI,
		Subnet6: func() string { v, _ := subnet6.Load().(string); return v },
		RuntimeReady: func(name string) bool {
			mu.Lock()
			defer mu.Unlock()
			return states[name].State == "Ready"
		}}
	if cfg.Contact != nil {
		cfg.Contact.OnRemoved(func() { a.HostRemoved(context.Background()) })
		a.LastContact, a.LastContactBoot, a.FenceApplies = cfg.Contact.Last, cfg.Contact.LastBoot, cfg.Contact.Fence
		if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
			a.FenceDir = fence.Dir // for kevasod fence-watch, which fences even when this agent is gone
		}
	}
	if cfg.DataDir != "" {
		a.OnEndpoints = func(servers []string) {
			if err := KeepServers(cfg.DataDir, servers); err != nil {
				cfg.Log("keep the control planes' URLs: %v", err)
			}
		}
	}
	if runtime.GOOS == "linux" {
		a.Host = hostexec.Local{} // provider volumes: format once, mount
	}
	if cas != nil {
		a.InterceptCA, a.ForgetCA = cas.Bundle, cas.Forget
	}
	if sandbox != nil {
		a.SandboxEndpointTLS, a.IdentityKey, a.ProxyAs = sandbox.tls, sandbox.key, proxy.Serve
	}
	if tr, ok := rts[v1.RuntimeTart].(*tart.Runtime); ok && macProxy { // pf and the gate for macOS silos
		go RunMacEgress(ctx, c, cfg.HostName, cfg.Log, tr, cas, upstream, held)
	}
	if macProxy { // a Mac: the local endpoint and the egress proxy on the guests' NAT (ADR 0012)
		a.EndpointListen = net.JoinHostPort(v1.EndpointAddress, strconv.Itoa(v1.EndpointPort))
		a.ProxyListen = net.JoinHostPort(v1.ProxyAddress, strconv.Itoa(v1.ProxyPort))
		a.ProxyAs = proxy.Serve
	}
	for _, rt := range rts {
		if usesBridge(rt) && runtime.GOOS == "linux" { // the local endpoint, on the silo bridge (ADR 0009)
			a.EndpointListen = net.JoinHostPort(v1.EndpointAddress, strconv.Itoa(v1.EndpointPort))
		}
	}
	a.Run(ctx)
}

// EndpointBound is the agent's Bound: the loaded bridge rules' bindings, which say which silo's
// port an address on the silo bridge is (K-002). A Mac has no silo bridge and loads no rules, so
// those bindings stay empty there and would refuse every guest: a macOS guest is known by its
// address on the Mac's NAT alone, which softnet keeps it from forging (ADR 0012). nil there.
func EndpointBound(mac bool, b *Bindings) func(netip.Addr) (string, bool) {
	if mac {
		return nil
	}
	return b.Port
}

// usesBridge reports whether a runtime puts its silos on the host's silo bridge (the firewall and
// the egress gate run for those).
func usesBridge(rt Installer) bool {
	switch rt.(type) {
	case chInstaller, *container.Runtime:
		return true
	}
	return false
}

// caBundle is the host's system CAs and the internal CA, for container silos.
func caBundle(internal []byte) []byte {
	b, _ := os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	if len(internal) > 0 {
		b = append(append(b, '\n'), internal...)
	}
	return b
}

// hasOpenShell reports whether one of the runtimes is an OpenShell one.
func hasOpenShell(rts map[string]Installer) bool {
	for _, rt := range rts {
		if _, ok := rt.(*openshell.Runtime); ok {
			return true
		}
	}
	return false
}

// fetchInternalCA reads the public internal CA certificate. A worker that already has it in its
// config doesn't call this.
func wantsInternalCA(rts map[string]Installer) bool {
	for _, rt := range rts {
		switch rt.(type) {
		case *openshell.Runtime, *container.Runtime:
			return true
		}
	}
	return false
}

func fetchInternalCA(ctx context.Context, c *client.Client) []byte {
	if c == nil {
		return nil
	}
	for i := 0; i < 5; i++ {
		b, err := c.Raw(ctx, http.MethodGet, "/internal-ca.crt")
		if err == nil && len(b) > 0 {
			return b
		}
		// Join already reached the API. A missing certificate isn't going to appear by waiting,
		// and a test server that doesn't serve one shouldn't be retried for seconds.
		if err == nil || client.IsNotFound(err) || ctx.Err() != nil || i == 4 {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(200 * time.Millisecond):
		}
	}
	return nil
}

// upstreamCAFile is the PEM the OpenShell gateway trusts upstream: the egress extra CA, if any,
// and the internal CA. The gateway has one bundle path.
// upstreamCADir holds the CA bundle OpenShell's gateway reads. Not kevasod's data folder: that is
// root-only (0700), and the gateway runs as its own user. The bundle is public certificates only.
var upstreamCADir = "/etc/kevaso"

func upstreamCAFile(dir, extra string, internal []byte) (string, error) {
	if len(internal) == 0 {
		return extra, nil
	}
	var b []byte
	if extra != "" {
		got, err := os.ReadFile(extra)
		if err != nil {
			return "", err
		}
		b = append(b, got...)
		if len(got) == 0 || got[len(got)-1] != '\n' {
			b = append(b, '\n')
		}
	}
	b = append(b, internal...)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "openshell-upstream-cas.pem") // readable by the gateway's own user
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// UpdateHost makes sure the Host declares the worker component and reports its runtimes,
// allocatable resources, mount classes and the IPv6 address it found (cfg.DetectIPv6), retrying on
// conflicts with the control plane's own heartbeat. It returns the Host as written.
func UpdateHost(ctx context.Context, c *client.Client, cfg Config, states map[string]v1.RuntimeStatus, mountDrivers []string) (*v1.Host, error) {
	detected := ""
	if cfg.DetectIPv6 != nil {
		detected = cfg.DetectIPv6(ctx)
	}
	for attempt := 0; attempt < 5; attempt++ {
		var h v1.Host
		if err := c.Get(ctx, "Host", "", cfg.HostName, &h); err != nil {
			return nil, err
		}
		// Its global IPv6 address as found now, in its status (a worker writes no spec): the
		// host's externalIPv6 while spec.externalIPv6, which wins, is empty. None found: IPv4 only.
		if cfg.DetectIPv6 != nil {
			if detected != h.Status.Network.ExternalIPv6 {
				cfg.Log("external IPv6 found: %q (was %q)", detected, h.Status.Network.ExternalIPv6)
			}
			h.Status.Network.ExternalIPv6 = detected
		}
		if h.Spec.Components.Worker == nil {
			w := &v1.WorkerSpec{}
			AddLabels(&h, cfg.Labels)
			for _, name := range cfg.Runtimes {
				rs := v1.RuntimeSpec{Name: name}
				if strings.HasPrefix(name, "openshell") {
					scope := cfg.GatewayScope
					if scope == "" {
						scope = openshell.ScopeNamespace
					}
					rs.Options = map[string]string{"gatewayScope": scope}
				}
				w.Runtimes = append(w.Runtimes, rs)
			}
			h.Spec.Components.Worker = w
			if err := c.Update(ctx, &h); err != nil {
				if client.IsConflict(err) {
					continue
				}
				return nil, err
			}
		}
		h.Status.Runtimes = states
		h.Status.Allocatable = allocatable()
		h.Status.MountDrivers = mountDrivers
		err := c.UpdateStatus(ctx, &h)
		if client.IsConflict(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return &h, nil
	}
	return nil, errors.New("host kept changing")
}

// allocatable is what silos may use: all CPUs but one, and memory minus 1Gi for the host itself.
func allocatable() v1.HostResources {
	cpus := runtime.NumCPU() - 1
	if cpus < 1 {
		cpus = 1
	}
	mem := memTotal() - 1<<30
	if mem < 512<<20 {
		mem = 512 << 20
	}
	return v1.HostResources{CPU: cpus, Memory: fmt.Sprintf("%dMi", mem>>20)}
}

// memTotalLinux reads MemTotal from /proc/meminfo (Linux); memTotal picks the reader per system.
func memTotalLinux() int64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 4 << 30 // no /proc: a plausible default
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var kb int64
		if strings.HasPrefix(sc.Text(), "MemTotal:") {
			if _, err := fmt.Sscanf(strings.TrimPrefix(sc.Text(), "MemTotal:"), "%d", &kb); err == nil {
				return kb << 10
			}
		}
	}
	return 4 << 30
}

// AddLabels gives h the labels it doesn't carry yet (kevasod worker --label, when the worker is
// first declared): a label already on the Host, set since by a person, wins.
func AddLabels(h *v1.Host, labels map[string]string) {
	for k, v := range labels {
		if h.Labels == nil {
			h.Labels = map[string]string{}
		}
		if _, ok := h.Labels[k]; !ok {
			h.Labels[k] = v
		}
	}
}
