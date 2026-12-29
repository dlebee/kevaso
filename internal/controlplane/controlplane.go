// Package controlplane is the control-plane component of kevasod: the API over TLS, the local admin
// socket, the cluster CA, and this host's own Host object with a Ready heartbeat.
//
// `kvoadm system install` installs it as a systemd service on the first host; it creates the CA on first start
// and keeps everything under DataDir (store.db, pki/).
package controlplane

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/hostfirewall"
	"kevaso.com/core/builtin/hostfirewall/nftables"
	"kevaso.com/core/builtin/kci/acme"
	kicdrivers "kevaso.com/core/builtin/kii"
	"kevaso.com/core/builtin/kri/openshell"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/approvals"
	"kevaso.com/core/internal/audit"
	"kevaso.com/core/internal/backup"
	"kevaso.com/core/internal/boottime"
	"kevaso.com/core/internal/claims"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/controllers/certificate"
	hostcontroller "kevaso.com/core/internal/controllers/host"
	ipcontroller "kevaso.com/core/internal/controllers/ip"
	nscontroller "kevaso.com/core/internal/controllers/namespace"
	"kevaso.com/core/internal/controllers/provider"
	servicecontroller "kevaso.com/core/internal/controllers/service"
	silocontroller "kevaso.com/core/internal/controllers/silo"
	"kevaso.com/core/internal/controllers/siloservice"
	"kevaso.com/core/internal/controllers/siloset"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/internal/fence"
	"kevaso.com/core/internal/ingress"
	"kevaso.com/core/internal/issuer"
	"kevaso.com/core/internal/jointoken"
	"kevaso.com/core/internal/kms"
	"kevaso.com/core/internal/leader"
	"kevaso.com/core/internal/leases"
	"kevaso.com/core/internal/mesh"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/plugins"
	"kevaso.com/core/internal/scheduler"
	"kevaso.com/core/internal/secrets"
	"kevaso.com/core/internal/store"
	"kevaso.com/core/internal/supervisor"
	"kevaso.com/core/internal/version"
	"kevaso.com/core/internal/worker"
	"kevaso.com/core/sdk/kci"
)

// Config is what the control plane needs.
type Config struct {
	ClusterName string
	HostName    string // this host's name
	// InternalIP and ExternalIP are this host's addresses (design §7.0: at least one), put on its
	// Host object and in the server certificate; other hosts reach it at its external IP if it has
	// one, else its internal IP (Reach; ADR 0010).
	InternalIP string
	ExternalIP string
	// DNSSuffix is the cluster's names' last label ("": kevaso), published on this host's status.
	DNSSuffix   string
	ExtraNames  []string // more names/IPs for the server certificate (DNS name, 127.0.0.1)
	DataDir     string
	Listen      string // TLS API, e.g. 0.0.0.0:6443
	AdminSocket string // e.g. /run/kevaso/admin.sock
	Heartbeat   time.Duration
	HostLease   time.Duration // a host without a heartbeat this long is lost (default 40s)
	Mesh        bool          // put this host on the WireGuard mesh (Linux; off in tests)
	// HostFirewall keeps this host's own firewall (builtin/hostfirewall; Linux; off in tests).
	HostFirewall bool
	Clock        clock.Clock
	// Worker, when set, also runs the worker component on this host (one-host clusters).
	Worker *worker.Config
	// CertControllers are cert-controllers registered on this host beyond the built-in ones
	// (acme, internal-ca), and DNSProviders the DNS providers acme's dns01 solvers may name.
	CertControllers kci.Registry
	DNSProviders    map[string]acme.DNSProvider
	// DefaultIssuers are the Issuers of Ingresses that name none: Public for public classes
	// (default letsencrypt), Private for private ones (default internal-ca).
	DefaultIssuers certificate.Defaults
	// Plugins are the provider plugins (load balancers, volumes, DNS); nil: none. kevasod watches
	// driver.Dir for them.
	Plugins *plugins.Registry
	// Supervise: run the providers' sides this host is picked for (internal/supervisor): through
	// its worker when it has one, else here (controller sides placed on systemNodes).
	Supervise bool
	// Approvals: how long requests for a person's yes wait, and how long access may last (§8.7).
	Approvals approvals.Limits
	// Leases: the longest a port may be open on a lease, and the limit when a silo sets none (§7.2d).
	Leases leases.Limits
	Log    func(format string, args ...any)
	// Store is StoreSQLite (default) or StoreEtcd; Etcd configures the embedded member.
	Store string
	Etcd  EtcdConfig
	// More than one system node (systemnodes.go, ADR 0006): Join on a node's first start takes it
	// into an existing cluster; StateOnly runs a light node (the etcd member only); ClusterDNS is
	// the control plane's one name (server certificates, the OIDC issuer); Leader times the
	// controllers' election; MemberEvery is how often the leader looks at the etcd members.
	Join        *JoinConfig
	StateOnly   bool
	ClusterDNS  string
	Leader      leader.Options
	MemberEvery time.Duration
	// Create is the explicit create mode (brainstorm §0.7): on a node with no cluster record, make a
	// new cluster. Without it, a node with no record never creates one. kevasod itself never sets
	// it: kvoadm system install writes the record first (kevasod admin create-cluster, CreateCluster).
	Create bool
}

func (c *Config) defaults() {
	if c.ClusterName == "" {
		c.ClusterName = "kevaso"
	}
	if c.Heartbeat <= 0 {
		// The worker's period: with a worker here, the heartbeat is also the fence's contact,
		// which must stay well under FenceAfter.
		c.Heartbeat = worker.DefaultHeartbeat
	}
	if c.Clock == nil {
		c.Clock = clock.Real{}
	}
	if c.Log == nil {
		c.Log = func(string, ...any) {}
	}
	if c.HostLease <= 0 {
		c.HostLease = 40 * time.Second
	}
	if c.MemberEvery <= 0 {
		c.MemberEvery = 5 * time.Second
	}
}

// Running is a started control plane.
type Running struct {
	APIAddr string // where the TLS API listens
	CA      *pki.CA
	Tokens  *jointoken.Issuer
	Cluster ClusterIdentity // the cluster this node serves, and its history (cluster.go)
	done    chan struct{}
	err     error
}

// Reach is where other hosts reach this one: its external IP if it has one, else its internal IP.
func (cfg Config) Reach() string {
	if cfg.ExternalIP != "" {
		return cfg.ExternalIP
	}
	return cfg.InternalIP
}

// apiNames are the names of the API on this process: its host name, its addresses, loopback,
// extra names, and the cluster DNS name. Other system nodes' names are read from Hosts.
func (cfg Config) apiNames() []string {
	names := append(append([]string{cfg.HostName}, cfg.ips()...), "127.0.0.1", "localhost")
	names = append(names, cfg.ExtraNames...)
	if cfg.ClusterDNS != "" {
		names = append(names, cfg.ClusterDNS)
	}
	return names
}

// ips are the host's addresses, internal first.
func (cfg Config) ips() []string {
	var out []string
	for _, a := range []string{cfg.InternalIP, cfg.ExternalIP} {
		if a != "" {
			out = append(out, a)
		}
	}
	return out
}

// Wait blocks until the control plane stopped and returns why.
func (r *Running) Wait() error { <-r.done; return r.err }

// Start brings the control plane up and returns once it serves; it stops when ctx ends.
func Start(ctx context.Context, cfg Config) (*Running, error) {
	cfg.defaults()
	if cfg.HostName == "" || cfg.Reach() == "" || cfg.DataDir == "" || cfg.Listen == "" || cfg.AdminSocket == "" {
		return nil, errors.New("control plane needs a host name, an internal or external IP, a data dir, a listen address and an admin socket")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	if cfg.HostFirewall { // before the join dials and the store's peers connect: see hostfirewall.Track
		hostfirewall.Track(ctx, nftables.Driver{}, cfg.DataDir, cfg.Log)
	}
	if err := prepareJoin(ctx, &cfg); err != nil {
		return nil, err
	}
	rec, err := prepareRecord(cfg)
	if err != nil {
		return nil, err
	}
	ca, err := loadOrCreateCA(cfg, rec)
	if err != nil {
		return nil, err
	}
	if err := checkBeforeOpen(cfg, rec); err != nil {
		return nil, err
	}
	names := cfg.apiNames()
	issueCert := func(now time.Time) (tls.Certificate, error) {
		return ca.ServerCert(names, now, apiserver.APICertTTL)
	}
	serverCert, err := issueCert(cfg.Clock.Now())
	if err != nil {
		return nil, err
	}
	serving := apiserver.NewServingCert(serverCert, issueCert, cfg.Clock.Now)
	serving.SetLog(cfg.Log)
	st, err := openStore(ctx, cfg, ca)
	if err != nil {
		return nil, err
	}
	ident, err := settleIdentity(ctx, st, cfg, rec)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	if cfg.StateOnly {
		r, err := startStateOnly(ctx, cfg, st)
		if r != nil {
			r.Cluster = ident
		}
		return r, err
	}
	tokens := &jointoken.Issuer{Store: st, Clock: cfg.Clock}
	_, port, _ := net.SplitHostPort(cfg.Listen)
	issuerHost := cfg.Reach()
	if cfg.ClusterDNS != "" { // one issuer for every system node: tokens work at any of them
		issuerHost = cfg.ClusterDNS
	}
	iss, err := issuer.New(ctx, st, cfg.Clock, "https://"+net.JoinHostPort(issuerHost, port))
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("issuer: %w", err)
	}
	auditLog := &audit.File{Path: filepath.Join(cfg.DataDir, "audit.log"), OnError: func(err error) { cfg.Log("audit: %v", err) }}
	iss.Audit = auditLog
	srv, err := apiserver.NewWithAuth(st, cfg.Clock, &apiserver.Auth{CA: ca, Tokens: tokens, Issuer: iss, Audit: auditLog})
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	// The master key for secrets: a root-only file next to the store (design §8.4a). A new one
	// only for a store that holds nothing sealed yet: over sealed secrets it'd open none of them,
	// and seal the next ones under a key no backup's escrow has.
	keyFile := filepath.Join(cfg.DataDir, "kms", "local.json")
	if _, err := os.Stat(keyFile); errors.Is(err, os.ErrNotExist) {
		if what := sealedData(ctx, st); what != "" {
			_ = st.Close()
			return nil, fmt.Errorf("kms: the master key (%s) is missing, but the store holds %s sealed with one: not making a new key. "+
				"Restore the key file, or run kevasod admin restore again onto an empty data dir", keyFile, what)
		}
	}
	localKMS, err := kms.OpenLocal(keyFile)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("kms: %w", err)
	}
	internalCA, err := loadOrCreateInternalCA(cfg)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	srv.SetAPINames(names)
	var ownHost *agent.HostSampler // with no worker here: this host's numbers for kvo top
	if cfg.Worker == nil {
		ownHost = &agent.HostSampler{}
		srv.SetOwnHost(cfg.HostName, ownHost.Usage)
	}
	srv.SetInternalCA(internalCA)
	srv.SetLog(cfg.Log)
	srv.SetApprovalLimits(cfg.Approvals)
	srv.SetLeaseLimits(cfg.Leases)
	if cfg.Plugins != nil {
		reg := cfg.Plugins
		srv.SetClasses(func() map[string]scheduler.Class { return provider.Classes(reg) })
		srv.SetNetworking(reg)
	}
	srv.SetVault(&secrets.Vault{Store: st, KMS: localKMS, Now: cfg.Clock.Now})
	srv.SetKMSAdmin(haKMS{localKMS, st})
	if st.etcd != nil {
		j := &joiner{cfg: cfg, st: st, clock: cfg.Clock.Now}
		srv.SetSystemNodeJoiner(j.join)
	}
	srv.SetBackup(func(ctx context.Context, pub []byte) ([]byte, error) {
		ks, _ := localKMS.Status(ctx)
		return backup.Make(ctx, cfg.DataDir, st.Snapshot,
			backup.Manifest{Cluster: cfg.ClusterName, Host: cfg.HostName, Created: cfg.Clock.Now(), KMSKeyID: ks.KeyID}, pub)
	})

	if err := os.MkdirAll(filepath.Dir(cfg.AdminSocket), 0o700); err != nil {
		_ = st.Close()
		return nil, err
	}
	adminL, err := apiserver.ListenAdminSocket(cfg.AdminSocket)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	apiL, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		_ = adminL.Close()
		_ = st.Close()
		return nil, err
	}
	apiSrv := srv.HTTPServer(false)
	apiSrv.TLSConfig = srv.TLSServing(serving.GetCertificate)
	go serving.Run(ctx, time.Hour)
	adminSrv := srv.HTTPServer(true)
	apiSrv.Handler = withControlPlane(apiSrv.Handler, st, true)
	adminSrv.Handler = withControlPlane(adminSrv.Handler, st, false)

	r := &Running{APIAddr: apiL.Addr().String(), CA: ca, Tokens: tokens, Cluster: ident, done: make(chan struct{})}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); errs <- serveErr(apiSrv.ServeTLS(apiL, "", "")) }()
	go func() { defer wg.Done(); errs <- serveErr(adminSrv.Serve(adminL)) }()

	admin, closeInProcess := srv.InProcess() // the components' own way in, not the admin socket
	hbCtx, stopHB := context.WithCancel(ctx)
	var contact *worker.Contact // with a worker here: the fence's contact and whether it applies
	var wm *agent.Watermark     // …and its judge of this control plane (§0.7)
	held := func() bool { return false }
	if cfg.Worker != nil {
		contact = &worker.Contact{}
		if wm = cfg.Worker.Watermark; wm == nil {
			dir := cfg.Worker.DataDir
			if dir == "" {
				dir = cfg.DataDir
			}
			wm = agent.OpenWatermark(filepath.Join(dir, "control-plane-watermark.json"), cfg.Log)
		}
		held = wm.Held
	}
	go heartbeat(hbCtx, admin, cfg, cfg.self(r.APIAddr, st), contact, held)
	if ownHost != nil {
		go ownHost.Run(hbCtx)
	}
	// Every system node serves the API; one at a time runs the controllers (systemnodes.go).
	go runLeader(hbCtx, st, cfg, func(ctx context.Context) {
		go expireApprovals(ctx, srv, cfg)
		if st.etcd != nil {
			go runMembers(ctx, admin, st, cfg, cfg.MemberEvery)
		}
		runControllers(ctx, admin, cfg, certDeps{store: st, kms: localKMS, ca: ca, internal: internalCA, dialDriver: srv.DialDriver})
	})
	if cfg.HostFirewall {
		fw := &hostfirewall.Agent{Client: admin, HostName: cfg.HostName, DataDir: cfg.DataDir, Log: cfg.Log, Driver: nftables.Driver{}, Tracked: true}
		go func() {
			if err := fw.Run(hbCtx); err != nil {
				cfg.Log("hostfirewall: %v", err)
			}
		}()
	}
	if cfg.Mesh {
		m := &mesh.Agent{Client: admin, HostName: cfg.HostName, Dir: filepath.Join(cfg.DataDir, "mesh"), Log: cfg.Log}
		go func() {
			if err := m.Run(hbCtx); err != nil {
				cfg.Log("mesh: %v", err)
			}
		}()
	}
	if cfg.Worker != nil {
		wc := *cfg.Worker
		wc.HostName, wc.Clock, wc.Log, wc.MeshSubnet, wc.Contact = cfg.HostName, cfg.Clock, cfg.Log, cfg.Mesh, contact
		wc.System = true
		if reg := cfg.Plugins; reg != nil {
			wc.ControllerRegistered = reg.Interfaces
		}
		if len(wc.InternalCA) == 0 && internalCA != nil {
			wc.InternalCA = internalCA.PEM
		}
		if wc.DataDir == "" {
			wc.DataDir = cfg.DataDir
		}
		rts, err := worker.NewRuntimes(wc)
		if err != nil {
			stopHB()
			closeInProcess()
			return nil, err
		}
		// This host's worker judges its answers as a worker-only host does (§0.7): its own client,
		// stamped, with the watermark kept in its data directory.
		if wc.Watermark == nil {
			wc.Watermark = wm // opened above, for the heartbeat too
		}
		wcl, closeWorker := workerClient(srv, st, wc.Watermark, cfg.HostName)
		// Its silos' own requests (the endpoint's API route) go with their token alone: never
		// through wcl, whose in-process connection is this host's identity.
		siloAPI, closeSiloAPI := srv.InProcessAnonymous(func(h http.Handler) http.Handler { return withControlPlane(h, st, true) })
		if wc.SiloAPI == nil {
			wc.SiloAPI = siloAPI
		}
		go func() {
			<-hbCtx.Done()
			closeWorker()
			closeSiloAPI()
		}()
		go worker.Run(hbCtx, wcl, wc, rts)
	}
	if cfg.Supervise && cfg.Worker == nil {
		// A system node without a worker runs only the controller sides placed on systemNodes; the
		// leader's registry finds this one's socket like any local side.
		providers, hostsInf := informer.New(admin, "Provider"), informer.New(admin, "Host")
		go providers.Run(hbCtx)
		go hostsInf.Run(hbCtx)
		sup := &supervisor.Supervisor{Client: admin, Host: cfg.HostName, System: true, Providers: providers, Hosts: hostsInf, Log: cfg.Log,
			Registered: func(name, _ string) map[string]string {
				if cfg.Plugins == nil {
					return nil
				}
				return cfg.Plugins.Interfaces(name)
			}}
		go sup.Run(hbCtx)
	}

	go func() {
		select {
		case <-ctx.Done():
		case err := <-errs:
			r.err = err
		}
		stopHB()
		closeInProcess()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = apiSrv.Shutdown(sctx)
		_ = adminSrv.Shutdown(sctx)
		wg.Wait()
		_ = st.Close()
		_ = os.Remove(cfg.AdminSocket)
		close(r.done)
	}()
	cfg.Log("API on https://%s, admin socket %s", r.APIAddr, cfg.AdminSocket)
	return r, nil
}

// expireApprovals marks requests for a person's yes that nobody answered in time, and, less
// often, removes the panes and bundles of silos that are gone.
func expireApprovals(ctx context.Context, srv *apiserver.Server, cfg Config) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for n := 0; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := srv.ExpireApprovals(ctx); err != nil && ctx.Err() == nil {
				cfg.Log("approvals: %v", err)
			}
			if err := srv.SweepLeases(ctx); err != nil && ctx.Err() == nil {
				cfg.Log("leases: %v", err)
			}
			if n%6 == 0 {
				if err := srv.SweepPanes(ctx); err != nil && ctx.Err() == nil {
					cfg.Log("panes: %v", err)
				}
			}
		}
	}
}

// runControllers starts the built-in controllers on informers fed through the admin socket.
// certControllers are the built-in cert-controllers plus the ones registered on this host (which
// can't replace a built-in one).
func certControllers(cfg Config, cd certDeps) kci.Registry {
	r := certificate.BuiltinCertControllers(cd.store, cd.kms, cd.ca, cd.internal, cfg.Clock.Now, cfg.DNSProviders)
	if a, ok := r["acme"].(*acme.Controller); ok && cfg.Plugins != nil {
		a.DNSLookup = func(name string) acme.DNSProvider {
			if _, ok := cfg.Plugins.DNS(name); !ok {
				return nil
			}
			return &provider.DNSProvider{Plugins: cfg.Plugins, Name: name, Owner: "kevaso:" + cfg.ClusterName + "/acme"}
		}
	}
	for n, c := range cfg.CertControllers {
		if _, builtin := r[n]; builtin {
			cfg.Log("cert-controller %s: that name is built in; ignored", n)
			continue
		}
		r[n] = c
		cfg.Log("cert-controller %s: %s", n, c.Info().Description)
	}
	for n := range cfg.DNSProviders {
		cfg.Log("dns provider %s registered", n)
	}
	return r
}

// certDeps are what the certificate controller needs beyond the API.
type certDeps struct {
	store    store.Store
	kms      kms.KMS
	ca       *pki.CA
	internal *pki.CA // what internal-ca signs with; not ca
	// dialDriver reaches a provider's controller side on a worker, through its tunnel.
	dialDriver func(ctx context.Context, host, provider string) (net.Conn, error)
}

func runControllers(ctx context.Context, c *client.Client, cfg Config, cd certDeps) {
	// Every cache a controller reads is made here, and no controller runs before all of them have
	// their first list (K-027): an empty cache is not an empty cluster.
	var caches []engine.Cache
	newInf := func(kind string) *informer.Informer {
		inf := informer.New(c, kind)
		caches = append(caches, inf)
		return inf
	}
	silos, hosts, ipInf := newInf("Silo"), newInf("Host"), newInf("IP")
	certs, ingresses, classes, issuers := newInf("Certificate"), newInf("Ingress"), newInf("IngressClass"), newInf("Issuer")
	if err := certificate.EnsureIssuers(ctx, c); err != nil {
		cfg.Log("built-in issuers: %v", err)
	}
	e := engine.New(cfg.Clock)
	e.OnError = func(ctrl string, k engine.Key, err error, retry time.Duration) {
		cfg.Log("%s: %s: %v (retry in %v)", ctrl, k, err, retry)
	}
	images, sets, services := newInf("VMImage"), newInf("SiloSet"), newInf("Service")
	var uniq *claims.Claims // cluster IPs, node ports, host ports: one holder each, by the store
	if cd.store != nil {
		uniq = &claims.Claims{Store: cd.store}
	}
	// How long each host has been silent, on this leader's clock, from its own start (K-014).
	contacts := hostcontroller.NewContacts(cfg.Clock.Now())
	gates := newInf("RestoreGate")
	storageClasses, providers, daemons := newInf("StorageClass"), newInf("Provider"), newInf("HostDaemon")
	ipSets := newInf("IPSet")
	// VolumeClaims and Volumes (the owner's P2): a local claim's data pins its silos to its host.
	volumeClaims, volumeObjs := newInf("VolumeClaim"), newInf("Volume")
	sc := &silocontroller.Controller{Client: c, Silos: silos, Hosts: hosts, IPs: ipInf, Images: images, Clock: cfg.Clock, Claims: uniq, Contacts: contacts,
		IPSets: ipSets, SiloSets: sets, VolumeClaims: volumeClaims, Volumes: volumeObjs}
	gates.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "RestoreGate", Name: k.Name}) })
	if cfg.Plugins != nil {
		reg := cfg.Plugins
		sc.Classes = func() map[string]scheduler.Class { return provider.Classes(reg) }
		sc.Networking = reg
	}
	e.Register(sc, engine.Options{Workers: 1})
	e.Register(&hostcontroller.Controller{Client: c, Hosts: hosts, Clock: cfg.Clock, Lease: cfg.HostLease, Claims: uniq, Contacts: contacts}, engine.Options{Workers: 1})
	silos.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "Silo", Namespace: k.Namespace, Name: k.Name}) })
	hosts.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "Host", Name: k.Name}) })
	ipInf.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "IP", Namespace: k.Namespace, Name: k.Name}) })
	ipCtl := &ipcontroller.Controller{Client: c, IPs: ipInf, Silos: silos, Services: services, Hosts: hosts, SiloSets: sets, IPSets: ipSets, Plugins: cfg.Plugins, Clock: cfg.Clock, Claims: uniq}
	e.Register(ipCtl, engine.Options{Workers: 1})
	e.Register(&ipcontroller.Sets{Client: c, IPSets: ipSets, IPs: ipInf, Silos: silos, SiloSets: sets, Hosts: hosts, Clock: cfg.Clock}, engine.Options{Workers: 1})
	ipSets.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "IPSet", Namespace: k.Namespace, Name: k.Name}) })
	namespaces := newInf("Namespace")
	e.Register(&nscontroller.Controller{Client: c, Clock: cfg.Clock}, engine.Options{Workers: 1})
	namespaces.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "Namespace", Name: k.Name}) })
	e.Register(&siloset.Controller{Client: c, Sets: sets, Silos: silos, Clock: cfg.Clock}, engine.Options{Workers: 2})
	e.Register(&servicecontroller.Controller{Client: c, Services: services, Silos: silos, Clock: cfg.Clock, Claims: uniq}, engine.Options{Workers: 2})
	e.Register(&siloservice.Controller{Client: c, Silos: silos, Services: services, Hosts: hosts, Version: version.Version}, engine.Options{Workers: 1}) // a silo's services as Service objects
	images.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "VMImage", Namespace: k.Namespace, Name: k.Name}) })
	sets.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "SiloSet", Namespace: k.Namespace, Name: k.Name}) })
	services.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "Service", Namespace: k.Namespace, Name: k.Name}) })
	cc := &certificate.Controller{Client: c, Store: cd.store, KMS: cd.kms, Clock: cfg.Clock, Defaults: cfg.DefaultIssuers, APINames: cfg.apiNames(),
		CertControllers: certControllers(cfg, cd),
		Certificates:    certs, Ingresses: ingresses, Classes: classes, Issuers: issuers, Log: cfg.Log, Silos: silos,
		Refused: func(class *v1.IngressClass, ing *v1.Ingress) (string, string) {
			return ingress.Refused(kicdrivers.Builtin(), class, ing)
		}}
	e.Register(cc, engine.Options{Workers: 2})
	e.Register(cc.IngressController(), engine.Options{Workers: 1})
	ingressesOf := func(match func(*v1.Ingress) bool) {
		for _, o := range ingresses.List() {
			if ing := o.(*v1.Ingress); match(ing) {
				e.Changed(engine.Key{Kind: "Ingress", Namespace: ing.Namespace, Name: ing.Name})
			}
		}
	}
	certs.AddHandler(func(k informer.Key) {
		e.Changed(engine.Key{Kind: "Certificate", Namespace: k.Namespace, Name: k.Name})
		ingressesOf(func(ing *v1.Ingress) bool { return ing.Namespace == k.Namespace && v1.CertificateFor(ing) == k.Name })
	})
	ingresses.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "Ingress", Namespace: k.Namespace, Name: k.Name}) })
	issuers.AddHandler(func(k informer.Key) { // an Issuer made or fixed: its certificates try again
		for _, o := range certs.List() {
			if c := o.(*v1.Certificate); c.Spec.Issuer == k.Name {
				e.Changed(engine.Key{Kind: "Certificate", Namespace: c.Namespace, Name: c.Name})
			}
		}
	})
	classes.AddHandler(func(k informer.Key) {
		ingressesOf(func(ing *v1.Ingress) bool { return ing.Spec.IngressClass == k.Name })
	})
	silos.AddHandler(func(k informer.Key) { // a controller's address shows in its Ingresses' status
		so, _ := silos.Get(k.Namespace, k.Name)
		s, _ := so.(*v1.Silo)
		for _, o := range classes.List() {
			cl := o.(*v1.IngressClass)
			if ctl := cl.Spec.Controller; ctl.Runs(s) || (ctl.Namespace == k.Namespace && ctl.Silo == k.Name) {
				ingressesOf(func(ing *v1.Ingress) bool { return ing.Spec.IngressClass == cl.Name })
			}
		}
	})
	// Binding, release, a Volume's data deleted, and where a local one's data is: with or without
	// providers (class local needs none; a nil registry knows no provider class).
	e.Register(&provider.Claims{Client: c, Claims: volumeClaims, Volumes: volumeObjs, Silos: silos, Plugins: cfg.Plugins}, engine.Options{Workers: 2})
	e.Register(&provider.VolumeData{Client: c, Claims: volumeClaims, Volumes: volumeObjs, Silos: silos, Plugins: cfg.Plugins}, engine.Options{Workers: 1})
	e.Register(&provider.LocalPlacement{Client: c, Silos: silos, Claims: volumeClaims, Volumes: volumeObjs}, engine.Options{Workers: 1})
	volumeClaims.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "VolumeClaim", Namespace: k.Namespace, Name: k.Name}) })
	volumeObjs.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "Volume", Name: k.Name}) })
	go volumeClaims.Run(ctx)
	go volumeObjs.Run(ctx)
	if reg := cfg.Plugins; reg != nil {
		reg.FromAPI(c, storageClasses, providers)
		if cd.dialDriver != nil {
			relays := &plugins.Relays{Dial: cd.dialDriver, Placed: func() map[string][]string {
				var hs []*v1.Host
				for _, o := range hosts.List() {
					hs = append(hs, o.(*v1.Host))
				}
				out := map[string][]string{}
				for _, o := range providers.List() {
					p := o.(*v1.Provider)
					if on := supervisor.ControllerHosts(p, hs); len(on) > 0 {
						out[p.Name] = on
					}
				}
				return out
			}}
			reg.Remote = relays.Remote
		}
		// What the providers said about each host, and the volumes controller's own records: what
		// those controllers act on, never what a worker may have written in a status (K-037).
		known := &provider.Providers{}
		ipCtl.HostProvider = known.Of // before the engine runs: a Provider IP is shared with its holder's host
		e.Register(&provider.Hosts{Client: c, Hosts: hosts, Plugins: reg, Providers: known}, engine.Options{Workers: 1})
		balancers := &provider.Balancers{Client: c, IPs: ipInf, Silos: silos, Services: services, Hosts: hosts, Plugins: reg, Clock: cfg.Clock, Providers: known}
		e.Register(balancers, engine.Options{Workers: 2})
		e.Register(provider.ServiceBalancers{Balancers: balancers}, engine.Options{Workers: 2})
		e.Register(&provider.Volumes{Client: c, Silos: silos, Hosts: hosts, Plugins: reg, Records: cd.store, Providers: known, Gates: gates}, engine.Options{Workers: 2})
		// DNS records: an Ingress on a class with dns makes and owns one per host name; Records
		// publishes every DNSRecord, those and the ones written by hand, through its provider.
		dnsRecords := newInf("DNSRecord")
		e.Register(&provider.IngressDNS{Client: c, Ingresses: ingresses, Classes: classes, Records: dnsRecords, Clock: cfg.Clock}, engine.Options{Workers: 1})
		e.Register(&provider.Records{Client: c, Records: dnsRecords, Ingresses: ingresses, Services: services, Silos: silos, Plugins: reg, Cluster: cfg.ClusterName, Clock: cfg.Clock}, engine.Options{Workers: 2})
		dnsRecords.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "DNSRecord", Namespace: k.Namespace, Name: k.Name}) })
		go dnsRecords.Run(ctx)
		classes.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "IngressClass", Name: k.Name}) })
		// Which controller side the registry uses, in each Provider's status (active).
		e.Register(&provider.HostDaemons{Client: c, Providers: providers, Daemons: daemons, Hosts: hosts, Plugins: reg, Host: cfg.HostName}, engine.Options{Workers: 1})
		providers.AddHandler(func(k informer.Key) { e.Changed(engine.Key{Kind: "Provider", Name: k.Name}) })
		daemons.AddHandler(func(k informer.Key) { // a HostDaemon's Provider looks again
			name := k.Name
			if o, ok := daemons.Get("", k.Name); ok {
				name = o.(*v1.HostDaemon).Spec.Provider
			} else if i := strings.IndexByte(name, '.'); i > 0 {
				name = name[:i]
			}
			e.Changed(engine.Key{Kind: "Provider", Name: name})
		})
		// A plugin came or went: everything that may use it looks again.
		dnsKick := make(chan struct{}, 1)
		kickDNS := func() {
			select {
			case dnsKick <- struct{}{}:
			default:
			}
		}
		providers.AddHandler(func(informer.Key) { kickDNS() })
		go (&provider.ProviderDNS{Client: c, Providers: providers, Plugins: reg, Log: cfg.Log}).Run(ctx, dnsKick)
		reg.OnChange = func() {
			kickDNS()
			for _, o := range providers.List() {
				e.Changed(engine.Key{Kind: "Provider", Name: o.(*v1.Provider).Name})
			}
			for _, o := range hosts.List() {
				e.Changed(engine.Key{Kind: "Host", Name: o.(*v1.Host).Name})
			}
			for _, o := range silos.List() {
				s := o.(*v1.Silo)
				e.Changed(engine.Key{Kind: "Silo", Namespace: s.Namespace, Name: s.Name})
			}
			for _, o := range ingresses.List() {
				ing := o.(*v1.Ingress)
				e.Changed(engine.Key{Kind: "Ingress", Namespace: ing.Namespace, Name: ing.Name})
			}
			for _, o := range services.List() {
				svc := o.(*v1.Service)
				e.Changed(engine.Key{Kind: "Service", Namespace: svc.Namespace, Name: svc.Name})
			}
		}
		go reg.Run(ctx)
	}
	for _, inf := range []*informer.Informer{certs, ingresses, classes, issuers} {
		go inf.Run(ctx)
	}
	go silos.Run(ctx)
	go hosts.Run(ctx)
	go gates.Run(ctx)
	go ipInf.Run(ctx)
	go images.Run(ctx)
	go sets.Run(ctx)
	go services.Run(ctx)
	go namespaces.Run(ctx)
	go ipSets.Run(ctx)
	go storageClasses.Run(ctx)
	go providers.Run(ctx)
	go daemons.Run(ctx)
	e.WaitFor(caches...)
	e.OnWait = func(kinds []string) { cfg.Log("controllers wait for their caches: %s", strings.Join(kinds, ", ")) }
	e.Run(ctx)
}

func serveErr(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// heartbeat makes sure this host's Host object exists and keeps its Ready condition fresh.
// With a worker here (contact set), a heartbeat that got through is also the fence's contact:
// written through the store, so a system node cut off from the majority stops getting it. Not
// while this node's worker is held (held, before and after the write; K-108): a beat sent held
// says so (Ready reason WorkerHeld), so it is no contact to the control plane either
// (hostctl.Beat); one sent trusted and answered held is the control plane's contact only, the
// safe side.
func heartbeat(ctx context.Context, c *client.Client, cfg Config, rep selfReport, contact *worker.Contact, held func() bool) {
	tick := func() {
		var h v1.Host
		err := c.Get(ctx, "Host", "", cfg.HostName, &h)
		switch {
		case client.IsNotFound(err):
			h = v1.Host{
				TypeMeta:   meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Host"},
				ObjectMeta: meta.ObjectMeta{Name: cfg.HostName},
				Spec: v1.HostSpec{InternalIP: cfg.InternalIP, ExternalIP: cfg.ExternalIP,
					Components: v1.HostComponents{ControlPlane: &v1.ControlPlaneSpec{}, Worker: systemWorkerSpec(cfg.Worker)}},
			}
			if cfg.Worker != nil {
				worker.AddLabels(&h, cfg.Worker.Labels)
			}
			if err = c.Create(ctx, &h); err != nil {
				cfg.Log("register host: %v", err)
				return
			}
		case err != nil:
			cfg.Log("heartbeat: %v", err)
			return
		case cfg.Worker != nil && h.Spec.Components.Worker == nil: // a worker here, not declared yet
			h.Spec.Components.Worker = systemWorkerSpec(cfg.Worker)
			worker.AddLabels(&h, cfg.Worker.Labels)
			if err := c.Update(ctx, &h); err != nil {
				cfg.Log("declare the worker component: %v", err)
				return
			}
			if err := c.Get(ctx, "Host", "", cfg.HostName, &h); err != nil {
				return
			}
		case h.Spec.InternalIP != cfg.InternalIP || h.Spec.ExternalIP != cfg.ExternalIP: // moved (restored onto a new machine)
			cfg.Log("host %s: internal IP %q → %q, external IP %q → %q", cfg.HostName, h.Spec.InternalIP, cfg.InternalIP, h.Spec.ExternalIP, cfg.ExternalIP)
			h.Spec.InternalIP, h.Spec.ExternalIP = cfg.InternalIP, cfg.ExternalIP
			if err := c.Update(ctx, &h); err != nil {
				cfg.Log("host address: %v", err)
				return
			}
			if err := c.Get(ctx, "Host", "", cfg.HostName, &h); err != nil {
				return
			}
		}
		stored := h.Status
		stored.Conditions = slices.Clone(h.Status.Conditions)
		reason, msg := "ControlPlaneUp", "API serving"
		if held() {
			// This beat is not the fence's contact: said in it, so it is none to the control plane
			// either (K-108).
			reason, msg = hostcontroller.ReasonWorkerHeld, "API serving; this node's worker is held (ControlPlaneBehind): not a contact"
		}
		meta.SetCondition(&h.Status.Conditions, meta.Condition{
			Type: "Ready", Status: meta.ConditionTrue, Reason: reason,
			Message: msg, ObservedGeneration: h.Generation,
		}, cfg.Clock.Now().UTC().Truncate(time.Second))
		isContact := hostcontroller.Beat(stored, &h.Status, cfg.Clock.Now())
		reportSelf(&h, rep)
		sent, sentBoot := cfg.Clock.Now(), boottime.Now() // when it was sent (§0.7, K-072)
		if err := c.UpdateStatus(ctx, &h); err != nil {
			if ctx.Err() == nil {
				cfg.Log("heartbeat status: %v", err)
			}
			return
		}
		if contact == nil {
			return
		}
		if isContact && !held() { // sent trusted, and still trusted once answered
			contact.Mark(sent, sentBoot)
		}
		hosts, err := c.List(ctx, "Host", "")
		if err != nil {
			return // undecided stays what it was
		}
		var hs []v1.Host
		for _, raw := range hosts.Items {
			if obj, _, err := v1.Decode(raw); err == nil {
				hs = append(hs, *obj.(*v1.Host))
			}
		}
		contact.SetFence(fence.Applies(hs, cfg.HostName))
	}
	tick()
	t := time.NewTicker(cfg.Heartbeat)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
}

// setHeartbeat records when this node last reported (M5's host-loss detection reads it): never
// the stamp it read, so every heartbeat that lands is a contact to the control plane (K-106).
func setHeartbeat(h *v1.Host, now time.Time) {
	h.Status.LastHeartbeat = hostcontroller.HeartbeatStamp(h.Status.LastHeartbeat, now)
}

// sealedData says what the store holds that a master key sealed ("": nothing): the recovery
// escrow, or secret values.
func sealedData(ctx context.Context, st store.Store) string {
	if _, err := st.Get(ctx, store.Key{Kind: secrets.KindEscrow, Name: "local"}); err == nil {
		return "the recovery escrow"
	}
	if l, _, err := st.List(ctx, store.Selector{Kind: secrets.KindValue}); err == nil && len(l) > 0 {
		return fmt.Sprintf("%d secret value(s)", len(l))
	}
	return ""
}

// systemWorkerSpec is the worker component a system node with a worker declares on its own Host
// (nil: no worker). Its worker writes as its host, which may write only status (as a worker-only
// host's does: there kvoadm worker install declares the component), so this node's control plane
// declares it, as worker.updateHost would: the same runtimes and gateway scope (its labels go on
// the Host itself: worker.AddLabels).
func systemWorkerSpec(w *worker.Config) *v1.WorkerSpec {
	if w == nil {
		return nil
	}
	spec := &v1.WorkerSpec{}
	for _, name := range w.Runtimes {
		rs := v1.RuntimeSpec{Name: name}
		if strings.HasPrefix(name, "openshell") {
			scope := w.GatewayScope
			if scope == "" {
				scope = openshell.ScopeNamespace
			}
			rs.Options = map[string]string{"gatewayScope": scope}
		}
		spec.Runtimes = append(spec.Runtimes, rs)
	}
	return spec
}
