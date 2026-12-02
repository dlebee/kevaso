package agent

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/sdk/kri"
)

// Endpoint is a host's local endpoint for its silos (design §8.2, ADR 0009): plain HTTP at
// http://169.254.42.1 inside every silo on the bridge, for what a silo asks for itself. It relays
// each request to the control plane, which decides; only the transport is here.
//
// Who is asking is where the request arrived: by default its source address, which the agent
// registered for the silo from the runtime's own status (the bridge drops anything a silo sends
// from another address), never anything in the request. A silo that needs no endpoint is
// never registered: the firewall drops its packets, and this answers 404 if one gets through.
//
// Every request needs the header Kevaso-Local: 1, and is refused with an Origin or Sec-Fetch-*
// header (a browser made it) or a Host that isn't the endpoint's (DNS rebinding). There are no
// redirects and no CORS headers, ever. The routes, all answering errors as {"error": "…"}:
//
//	GET  /v1/secrets/NAME/KEY[?for=D&wait=D&approval=A]      200 that key's bytes (application/octet-stream), Kevaso-Version: N
//	GET  /v1/secrets/NAME/*[?for=D&wait=D&approval=A]        200 every key its entry gives: {"data": {KEY: base64}, "version": N}
//	                                                         (application/json). /v1/secrets/NAME alone is refused (400):
//	                                                         a key is always named.
//	POST /v1/sign/KEY[?slot=N&for=D&wait=D&approval=A]       body: the payload (≤ 512 KiB); 200 the signature, hex
//	GET  /v1/keys/KEY                                        200 the public key, hex
//	POST /v1/ports/NAME/open[?for=D&wait=D&approval=A]       200 {"port": NAME, "until": TIME, "clamped": BOOL}
//	POST /v1/ports/NAME/close                                200 {"port": NAME, "closed": true}
//	POST /v1/panes                                   body {"panes": [REPORT, …]} (application/json); 204
//	PUT  /v1/panes/bundles/sha256:HEX                body: an HTML pane's bundle (ADR 0007); 204
//
// A call that needs a person's yes (§8.7) answers 428 {"pending": {"namespace", "name",
// "expiresAt"}, "error": …} (and Kevaso-Approval: NAME): the client asks again with approval=NAME
// until it's answered. A secret or key that isn't the silo's answers 404 exactly like one that
// doesn't exist.
type Endpoint struct {
	Client   *client.Client
	HostName string
	Log      func(string, ...any)
	// Identify says which silo a request came from, from where it arrived only (nil: its source
	// address, as registered).
	Identify func(*http.Request) (kri.ID, bool)
	// Hosts are the Host headers accepted (nil: 169.254.42.1 and 169.254.42.1:80).
	Hosts []string
	// Bound says which port (tap or veth) the loaded bridge ruleset binds an address to (K-002):
	// only then is the source address the port. A request is taken for a silo only when its
	// address is bound to that silo's own port. Nil: the address alone, as before the worker
	// gives it (its loaded bindings).
	Bound func(netip.Addr) (port string, ok bool)
	// Held, if set, says whether this worker is held (its control plane older than what it saw,
	// §0.7; the agent's ControlPlaneHeld). K-097: while held nothing is asked of the control plane
	// for a silo: its answers (a secret, a signature, a port lease) could be of a state from before
	// a secret was taken away.
	Held func() bool
	// API passes a silo's own requests on to the cluster API (v1.SiloAPIPath): a client with no
	// certificate of the host's (client.Anonymous), so a request carries the silo's token and
	// nothing else. APIFor says which silos may use it: those that run as a service account. Nil:
	// no route.
	API    *client.Client
	APIFor func(kri.ID) bool
	// Panes takes pushed panes; nil: no pane routes.
	Panes *PaneInbox

	// Proxy, if set, serves a request for /proxy/HOST/… as the egress proxy for the silo (the
	// sandbox endpoint: deliver: proxy as a base URL).
	Proxy func(w http.ResponseWriter, r *http.Request, id kri.ID, host string)

	mu       sync.Mutex
	byAddr   map[netip.Addr]kri.ID
	byToken  map[[32]byte]kri.ID
	inFlight map[string]int // by silo uid
}

// Endpoint limits.
const (
	endpointMaxBody     = 512 << 10
	endpointMaxInFlight = 8
)

// Server is an http.Server for the endpoint, with its limits.
func (e *Endpoint) Server() *http.Server {
	return &http.Server{Handler: e, MaxHeaderBytes: 8 << 10, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second}
}

// Register says that requests from addr are silo id's (its address on the bridge, from its
// runtime). An address registered for another silo before is now this one's.
func (e *Endpoint) Register(addr netip.Addr, id kri.ID) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.byAddr == nil {
		e.byAddr = map[netip.Addr]kri.ID{}
	}
	for a, cur := range e.byAddr {
		if cur.UID == id.UID && a != addr {
			delete(e.byAddr, a)
		}
	}
	e.byAddr[addr] = id
}

// Unregister forgets a silo (it's gone from this host, or needs no endpoint any more).
func (e *Endpoint) Unregister(uid string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for a, cur := range e.byAddr {
		if cur.UID == uid {
			delete(e.byAddr, a)
		}
	}
}

// BySource is the default Identify: the registered silo whose address the request came from.
func (e *Endpoint) BySource(r *http.Request) (kri.ID, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return kri.ID{}, false
	}
	addr := ap.Addr().Unmap()
	e.mu.Lock()
	id, ok := e.byAddr[addr]
	e.mu.Unlock()
	if !ok {
		return kri.ID{}, false
	}
	if e.Bound != nil {
		if port, bound := e.Bound(addr); !bound || port != cloudhypervisor.NamesFor(id).Tap {
			return kri.ID{}, false // no ruleset binds it to this silo's port: anyone could send it
		}
	}
	return id, true
}

func (e *Endpoint) log(f string, a ...any) {
	if e.Log != nil {
		e.Log(f, a...)
	}
}

type endpointError struct {
	Error   string               `json:"error"`
	Pending *client.ApprovalWait `json:"pending,omitempty"`
}

func endpointFail(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(endpointError{Error: msg})
}

var endpointName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)

// ServeHTTP implements http.Handler.
func (e *Endpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	identify := e.Identify
	if identify == nil {
		identify = e.BySource
	}
	id, ok := identify(r)
	if !ok {
		endpointFail(w, http.StatusNotFound, "no Kevaso endpoint for this address")
		return
	}
	hosts := e.Hosts
	if hosts == nil {
		hosts = []string{v1.EndpointAddress, v1.EndpointAddress + ":" + strconv.Itoa(v1.EndpointPort)}
	}
	if rest, isProxy := strings.CutPrefix(r.URL.Path, "/proxy/"); isProxy && e.Proxy != nil && slices.Contains(hosts, r.Host) {
		host, path, _ := strings.Cut(rest, "/")
		r.URL.Path = "/" + path
		r.Header.Del(v1.TokenHeader) // the silo's identity never goes on
		e.Proxy(w, r, id, strings.ToLower(host))
		return
	}
	switch {
	case r.Method == http.MethodOptions:
		endpointFail(w, http.StatusMethodNotAllowed, "no OPTIONS here (and no CORS)")
		return
	case r.Header.Get(v1.EndpointHeader) != "1":
		endpointFail(w, http.StatusForbidden, "every request needs the header "+v1.EndpointHeader+": 1")
		return
	case len(r.Header.Values("Origin")) > 0 || hasSecFetch(r.Header):
		endpointFail(w, http.StatusForbidden, "requests from a browser are refused")
		return
	case !slices.Contains(hosts, r.Host):
		endpointFail(w, http.StatusForbidden, "Host must be "+v1.EndpointAddress)
		return
	}
	if r.URL.Path == "/v1/panes" || strings.HasPrefix(r.URL.Path, "/v1/panes/") {
		e.servePanes(w, r, id)
		return
	}
	if r.URL.Path == v1.SiloAPIPath || strings.HasPrefix(r.URL.Path, v1.SiloAPIPath+"/") {
		e.serveAPI(w, r, id)
		return
	}
	op, name, key, method, ok := endpointRoute(r.URL.Path)
	if !ok && strings.HasPrefix(r.URL.Path, "/v1/secrets/") && strings.Count(r.URL.Path, "/") == 3 {
		endpointFail(w, http.StatusBadRequest, r.URL.Path+": name a key: "+r.URL.Path+"/KEY for one key, or "+r.URL.Path+"/* for every key")
		return
	}
	if !ok {
		endpointFail(w, http.StatusNotFound, "no such route: "+r.URL.Path)
		return
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		endpointFail(w, http.StatusMethodNotAllowed, r.Method+" "+r.URL.Path+": use "+method)
		return
	}
	if !endpointName.MatchString(name) {
		endpointFail(w, http.StatusBadRequest, fmt.Sprintf("name %q: lower-case letters, digits, - and .", name))
		return
	}
	if key != "" && key != v1.AllKeys && !v1.ValidKey(key) {
		endpointFail(w, http.StatusBadRequest, fmt.Sprintf("key %q: letters, digits, - _ and ., or * for every key", key))
		return
	}
	if e.Held != nil && e.Held() {
		endpointFail(w, http.StatusServiceUnavailable, "this host is held (its control plane is older than what it saw): nothing is asked of it until that ends")
		return
	}
	if !e.enter(id.UID) {
		endpointFail(w, http.StatusTooManyRequests, "too many requests at once from this silo")
		return
	}
	defer e.leave(id.UID)
	req := client.BrokerRequest{Op: op, Name: name, Key: key}
	q := r.URL.Query()
	if op != client.OpPublicKey && op != client.OpPortClose {
		for _, p := range []struct {
			key string
			to  *string
		}{{"for", &req.For}, {"wait", &req.Wait}} {
			if v := q.Get(p.key); v != "" {
				if d, err := time.ParseDuration(v); err != nil || d <= 0 {
					endpointFail(w, http.StatusBadRequest, fmt.Sprintf("%s=%q: a duration such as 30m", p.key, v))
					return
				}
				*p.to = v
			}
		}
		if a := q.Get("approval"); a != "" {
			if !endpointName.MatchString(a) {
				endpointFail(w, http.StatusBadRequest, fmt.Sprintf("approval=%q: an approval's name", a))
				return
			}
			req.Approval = a
		}
	}
	if op == client.OpSign {
		payload, err := io.ReadAll(http.MaxBytesReader(w, r.Body, endpointMaxBody))
		if err != nil {
			endpointFail(w, http.StatusRequestEntityTooLarge, "the payload is at most 512 KiB")
			return
		}
		req.Payload = payload
	}
	var resp client.BrokerResponse
	err := e.Client.Call(r.Context(), http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{
		Namespace: id.Namespace, Name: id.Name, UID: id.UID, Host: e.HostName, Request: req}, &resp)
	defer clear(resp.Value)
	defer func() {
		for _, b := range resp.Data {
			clear(b)
		}
	}()
	if err != nil {
		e.log("endpoint %s/%s: %v", id.Namespace, id.Name, err)
		endpointFail(w, http.StatusServiceUnavailable, "the control plane can't be reached; try again")
		return
	}
	e.answer(w, op, name, resp)
}

func hasSecFetch(h http.Header) bool {
	for k := range h {
		if strings.HasPrefix(http.CanonicalHeaderKey(k), "Sec-Fetch-") {
			return true
		}
	}
	return false
}

// endpointRoute maps a path to its op, the name (and a secret's key) in it and its method. Exact
// matches only: no cleaning, no trailing slashes, no redirects.
func endpointRoute(path string) (op, name, key, method string, ok bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < 3 || parts[0] != "v1" || parts[2] == "" {
		return "", "", "", "", false
	}
	switch {
	case len(parts) == 4 && parts[1] == "secrets" && parts[3] != "":
		return client.OpGetSecret, parts[2], parts[3], http.MethodGet, true
	case len(parts) == 3 && parts[1] == "sign":
		return client.OpSign, parts[2], "", http.MethodPost, true
	case len(parts) == 3 && parts[1] == "keys":
		return client.OpPublicKey, parts[2], "", http.MethodGet, true
	case len(parts) == 4 && parts[1] == "ports" && parts[3] == "open":
		return client.OpPortOpen, parts[2], "", http.MethodPost, true
	case len(parts) == 4 && parts[1] == "ports" && parts[3] == "close":
		return client.OpPortClose, parts[2], "", http.MethodPost, true
	}
	return "", "", "", "", false
}

// SecretKeys is the answer to GET /v1/secrets/NAME/*: every key the silo's entry gives.
type SecretKeys struct {
	Data    map[string][]byte `json:"data"`
	Version int64             `json:"version"`
}

// answer writes the control plane's answer as the route's.
func (e *Endpoint) answer(w http.ResponseWriter, op, name string, resp client.BrokerResponse) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	if resp.Pending != nil {
		p := resp.Pending
		h.Set("Content-Type", "application/json")
		h.Set("Kevaso-Approval", p.Name)
		w.WriteHeader(http.StatusPreconditionRequired)
		_ = json.NewEncoder(w).Encode(endpointError{Pending: p,
			Error: fmt.Sprintf("waiting for a person's yes: kvo approve %s -n %s (ask again with approval=%s)", p.Name, p.Namespace, p.Name)})
		return
	}
	if resp.Error != "" {
		status := http.StatusForbidden
		if resp.Code == client.CodeNotFound {
			status = http.StatusNotFound
		}
		endpointFail(w, status, resp.Error)
		return
	}
	switch op {
	case client.OpGetSecret:
		if resp.Data != nil {
			h.Set("Content-Type", "application/json")
			h.Set("Kevaso-Version", strconv.FormatInt(resp.Version, 10))
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(SecretKeys{Data: resp.Data, Version: resp.Version})
			return
		}
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Kevaso-Version", strconv.FormatInt(resp.Version, 10))
		h.Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp.Value)
	case client.OpSign:
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, hex.EncodeToString(resp.Signature)+"\n")
	case client.OpPublicKey:
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, resp.PublicKey+"\n")
	case client.OpPortOpen:
		if resp.Until == nil {
			endpointFail(w, http.StatusBadGateway, "port "+name+": no end time in the control plane's answer")
			return
		}
		h.Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(PortOpened{Port: name, Until: *resp.Until, Clamped: resp.Clamped})
	case client.OpPortClose:
		h.Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(PortClosed{Port: name, Closed: true})
	}
}

// PortOpened is the answer to POST /v1/ports/NAME/open. Clamped: the time asked was more than the
// lease's max, so it's open for the max.
type PortOpened struct {
	Port    string    `json:"port"`
	Until   time.Time `json:"until"`
	Clamped bool      `json:"clamped"`
}

// PortClosed is the answer to POST /v1/ports/NAME/close.
type PortClosed struct {
	Port   string `json:"port"`
	Closed bool   `json:"closed"`
}

func (e *Endpoint) enter(uid string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.inFlight == nil {
		e.inFlight = map[string]int{}
	}
	if e.inFlight[uid] >= endpointMaxInFlight {
		return false
	}
	e.inFlight[uid]++
	return true
}

func (e *Endpoint) leave(uid string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.inFlight[uid]--; e.inFlight[uid] <= 0 {
		delete(e.inFlight, uid)
	}
}

// ServeEndpoint serves the endpoint on addr until ctx ends, trying again while the address isn't
// there yet (the network side puts it on the bridge once the bridge exists).
func (e *Endpoint) ServeEndpoint(ctx context.Context, addr string) {
	srv := e.Server()
	go func() { <-ctx.Done(); _ = srv.Close() }()
	for ctx.Err() == nil {
		var lc net.ListenConfig
		l, err := lc.Listen(ctx, "tcp4", addr)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
				continue
			}
		}
		e.log("local endpoint for silos on %s", addr)
		if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			e.log("local endpoint: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// Affected returns the silos (of those given) that receive something from a changed secret,
// EgressPolicy or OpenShellPolicy: for a secret, every silo naming it (env, envFrom, secrets);
// for an EgressPolicy, every silo of its namespace (its selector, before or after the change,
// may be any of them); for an OpenShellPolicy, every silo listing it. That's the rotation
// fan-out: one secret, many silos, renewed in one place (design §8.4).
func Affected(silos []*v1.Silo, kind, namespace, name string) []*v1.Silo {
	var out []*v1.Silo
	for _, s := range silos {
		if s.Namespace != namespace {
			continue
		}
		switch kind {
		case "EgressPolicy":
			out = append(out, s)
		case "OpenShellPolicy":
			if slices.Contains(s.Spec.OpenShellPolicies, name) {
				out = append(out, s)
			}
		case "Secret":
			if _, ok := s.Spec.SecretUses()[name]; ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// paneDigest is the only name PUT /v1/panes/bundles/ accepts.
var paneDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// servePanes is POST /v1/panes and PUT /v1/panes/bundles/sha256:HEX. Exact paths only.
func (e *Endpoint) servePanes(w http.ResponseWriter, r *http.Request, id kri.ID) {
	if e.Panes == nil {
		endpointFail(w, http.StatusNotFound, "this host takes no panes")
		return
	}
	bundle := false
	var digest string
	switch {
	case r.URL.Path == "/v1/panes":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			endpointFail(w, http.StatusMethodNotAllowed, r.Method+" "+r.URL.Path+": use POST")
			return
		}
	case strings.HasPrefix(r.URL.Path, "/v1/panes/bundles/"):
		digest = strings.TrimPrefix(r.URL.Path, "/v1/panes/bundles/")
		if !paneDigest.MatchString(digest) {
			endpointFail(w, http.StatusNotFound, "no such route: "+r.URL.Path)
			return
		}
		if r.Method != http.MethodPut {
			w.Header().Set("Allow", http.MethodPut)
			endpointFail(w, http.StatusMethodNotAllowed, r.Method+" "+r.URL.Path+": use PUT")
			return
		}
		bundle = true
	default:
		endpointFail(w, http.StatusNotFound, "no such route: "+r.URL.Path)
		return
	}
	if e.Held != nil && e.Held() {
		endpointFail(w, http.StatusServiceUnavailable, "this host is held (its control plane is older than what it saw): nothing is asked of it until that ends")
		return
	}
	if !e.enter(id.UID) {
		endpointFail(w, http.StatusTooManyRequests, "too many requests at once from this silo")
		return
	}
	defer e.leave(id.UID)
	if !bundle {
		e.Panes.ServeReports(w, r, id)
		return
	}
	e.Panes.ServeBundle(w, r, id, digest)
}

// apiPaths are the API's routes a silo may reach through its endpoint: the API itself and who it
// is. Never /admin, /enroll, /renew, /agent or the rest of what hosts and people use.
var apiPaths = []string{"/apis/", "/auth/whoami", "/auth/can-i"}

// endpointMaxAPIBody bounds a request body passed on to the API.
const endpointMaxAPIBody = 4 << 20

// serveAPI passes a silo's request on to the cluster API: only for a silo that runs as a service
// account, with its own bearer token, and nothing of the host's. A watch streams for as long as it
// lasts (no write deadline).
func (e *Endpoint) serveAPI(w http.ResponseWriter, r *http.Request, id kri.ID) {
	if e.API == nil {
		endpointFail(w, http.StatusNotFound, "this host passes nothing on to the cluster API")
		return
	}
	if e.APIFor != nil && !e.APIFor(id) {
		endpointFail(w, http.StatusForbidden, "this silo doesn't run as a service account (spec.serviceAccount): it has no identity for the cluster API")
		return
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		endpointFail(w, http.StatusUnauthorized, "send the silo's token: Authorization: Bearer $(cat "+v1.ServiceAccountDir+"/token)")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, v1.SiloAPIPath)
	allowed := false
	for _, p := range apiPaths {
		allowed = allowed || path == strings.TrimSuffix(p, "/") || strings.HasPrefix(path, p)
	}
	if !allowed {
		endpointFail(w, http.StatusNotFound, "no such route through the endpoint: "+r.URL.Path+" (the cluster API is under "+v1.SiloAPIPath+"/apis/)")
		return
	}
	target := e.API.BaseURL + path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target, http.MaxBytesReader(w, r.Body, endpointMaxAPIBody))
	if err != nil {
		endpointFail(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, h := range []string{"Authorization", "Content-Type", "Accept"} {
		if v := r.Header.Get(h); v != "" {
			out.Header.Set(h, v)
		}
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	resp, err := e.API.HTTP.Do(out)
	if err != nil {
		e.log("endpoint %s/%s: the API: %v", id.Namespace, id.Name, err)
		endpointFail(w, http.StatusBadGateway, "the cluster API can't be reached; try again")
		return
	}
	defer func() { _ = resp.Body.Close() }()
	for _, h := range []string{"Content-Type", "Cache-Control", "Warning", "Retry-After"} {
		for _, v := range resp.Header.Values(h) {
			w.Header().Add(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	buf := make([]byte, 32<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if rerr != nil {
			return
		}
	}
}

// ServeProxy serves the egress proxy (deliver: proxy) at addr for silos the endpoint knows by
// their address (a macOS guest: v1.ProxyAddress:v1.ProxyPort on the Mac, where no gate runs),
// until ctx ends. The same three ways as the gate's: a forward proxy (an absolute http://HOST/…
// request), a base URL with Host: HOST, or a base URL with the host in its path (/proxy/HOST/…).
func (e *Endpoint) ServeProxy(ctx context.Context, addr string) {
	srv := &http.Server{Handler: http.HandlerFunc(e.serveProxy), MaxHeaderBytes: 64 << 10, ReadHeaderTimeout: 30 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	for ctx.Err() == nil {
		var lc net.ListenConfig
		l, err := lc.Listen(ctx, "tcp4", addr)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
				continue
			}
		}
		e.log("egress proxy for silos on %s", addr)
		if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			e.log("egress proxy: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

func (e *Endpoint) serveProxy(w http.ResponseWriter, r *http.Request) {
	identify := e.Identify
	if identify == nil {
		identify = e.BySource
	}
	id, ok := identify(r)
	if !ok || e.Proxy == nil {
		http.Error(w, "egress proxy: not a silo of this host", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodConnect {
		http.Error(w, "egress proxy: CONNECT tunnels TLS the proxy can't add a secret to: send plain http://HOST requests (the proxy calls https://HOST)", http.StatusMethodNotAllowed)
		return
	}
	host := proxyHostOf(r.Host)
	switch {
	case r.URL.IsAbs():
		if r.URL.Scheme != "http" {
			http.Error(w, "egress proxy: send http://"+r.URL.Host+" (the proxy calls https itself)", http.StatusBadRequest)
			return
		}
		host = proxyHostOf(r.URL.Host)
	case host == v1.ProxyAddress && strings.HasPrefix(r.URL.Path, "/proxy/"):
		rest := strings.TrimPrefix(r.URL.Path, "/proxy/")
		var path string
		host, path, _ = strings.Cut(rest, "/")
		host, r.URL.Path, r.URL.RawPath = proxyHostOf(host), "/"+path, ""
	}
	e.Proxy(w, r, id, host)
}

// proxyHostOf is a Host header's name, lower case, with no port or trailing dot.
func proxyHostOf(h string) string {
	h = strings.ToLower(h)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.TrimSuffix(h, ".")
}
