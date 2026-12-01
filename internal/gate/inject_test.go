package gate

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// injectRig is a gate and proxy for one silo (uid u1) with an intercept entry and a proxy entry
// for api.allowed.test and api.proxied.test; names resolve to a public address, and the dialer
// reaches the test's upstream.
type injectRig struct {
	gate, proxy string
	trust       *x509.CertPool // what the silo trusts: its intercept CAs
	up          *upstream
	mu          sync.Mutex
	approval    bool
	asked       []string
	answer      error
	logged      []string
}

func newInjectRig(t *testing.T, restricted bool) *injectRig {
	t.Helper()
	r := &injectRig{up: newUpstream(t)}
	cas := &SiloCAs{Dir: t.TempDir()}
	s := &v1.Silo{ObjectMeta: meta.ObjectMeta{Namespace: "dev", Name: "agent", UID: "u1", Labels: map[string]string{"app": "agent"}},
		Spec: v1.SiloSpec{Secrets: []v1.SiloSecret{
			{Name: "gh", Key: "token", Deliver: v1.DeliverIntercept, To: &v1.InjectTarget{Host: "api.allowed.test"}},
			{Name: "ai", Key: "token", Deliver: v1.DeliverProxy, To: &v1.InjectTarget{Host: "api.proxied.test", Header: "x-api-key", Format: "{{value}}"}},
		}}}
	var pols []*v1.EgressPolicy
	if restricted {
		pols = []*v1.EgressPolicy{{ObjectMeta: meta.ObjectMeta{Namespace: "dev", Name: "closed"}}}
	}
	pol := PolicyFor(s, pols)
	bundle, err := cas.Bundle("u1", s.Spec.InterceptHosts())
	if err != nil {
		t.Fatal(err)
	}
	r.trust = x509.NewCertPool()
	r.trust.AppendCertsFromPEM(bundle)
	_, upPort, _ := net.SplitHostPort(r.up.addr)
	g := &Gate{
		CAs:  cas,
		Silo: func(ip netip.Addr) (Policy, bool) { return pol, ip.IsLoopback() },
		Injections: func(_ context.Context, key, mode string) (map[string][]Injection, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			if key != "dev/agent" {
				return nil, fmt.Errorf("asked for %s", key)
			}
			return map[string]map[string][]Injection{
				"intercept": {"api.allowed.test": {{Header: "Authorization", Value: "Bearer gh-123", Secret: "gh", Approval: r.approval}}},
				"proxy":     {"api.proxied.test": {{Header: "x-api-key", Value: "ai-456", Secret: "ai", Approval: r.approval}}},
			}[mode], nil
		},
		Ask: func(_ context.Context, key, mode, secret, host, method, path string) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.asked = append(r.asked, strings.Join([]string{key, mode, secret, method, host + path}, " "))
			return r.answer
		},
		OrigDst: func(net.Conn) (netip.AddrPort, error) { return netip.MustParseAddrPort("203.0.113.9:443"), nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.50")}, nil
		},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(addr)
			if port != "443" {
				return nil, errors.New("only 443")
			}
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", upPort))
		},
		Upstream: r.up.roots,
		Log: func(f string, a ...any) {
			r.mu.Lock()
			r.logged = append(r.logged, fmt.Sprintf(f, a...))
			r.mu.Unlock()
		},
	}
	for _, l := range []*string{&r.gate, &r.proxy} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		if l == &r.gate {
			go func() { _ = g.Serve(context.Background(), ln) }()
		} else {
			go func() { _ = g.ServeProxy(context.Background(), ln) }()
		}
		*l = ln.Addr().String()
	}
	return r
}

func (r *injectRig) log() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.logged, "\n")
}

// via the gate: HTTPS as the silo makes it, to the gate as if to sni.
func (r *injectRig) intercepted(sni string, roots *x509.CertPool, host, auth string) (map[string]string, int, error) {
	return (&env{gate: r.gate}).get(sni, roots, host, auth)
}

// proxied: plain HTTP to the proxy, as a forward proxy (absolute URL) or a base URL with Host.
func (r *injectRig) proxied(forward bool, target, host, auth string) (map[string]string, int, string) {
	var tr *http.Transport
	req, _ := http.NewRequest(http.MethodGet, "http://"+r.proxy+"/v1/models", nil)
	if forward {
		pu, _ := url.Parse("http://" + r.proxy)
		tr = &http.Transport{Proxy: http.ProxyURL(pu)}
		req, _ = http.NewRequest(http.MethodGet, target+"/v1/models", nil)
	} else {
		tr = &http.Transport{}
		req.Host = host
	}
	if auth != "" {
		req.Header.Set("x-api-key", auth)
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return nil, 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	var got map[string]string
	_ = json.Unmarshal(b, &got)
	return got, resp.StatusCode, string(b)
}

// intercept: the silo's own HTTPS to its intercepted host gets the secret, with a certificate
// from its own name-constrained CA; its own header is replaced; a request for another host over
// that TLS (domain fronting) is refused; with no policy selecting the silo, other hosts pass
// through untouched; a client that doesn't trust the silo's CA is told what to use instead.
func TestIntercept(t *testing.T) {
	r := newInjectRig(t, false)
	got, code, err := r.intercepted("api.allowed.test", r.trust, "", "Bearer fake")
	if err != nil || code != 200 || got["auth"] != "Bearer gh-123" || got["host"] != "api.allowed.test" {
		t.Fatalf("intercept: %v %d %v", got, code, err)
	}
	if _, code, err := r.intercepted("api.allowed.test", r.trust, "other.test", ""); err != nil || code != http.StatusForbidden {
		t.Fatalf("domain fronting: %d %v", code, err)
	}
	// Another host: the silo's own TLS, through to the real host (no policy selects it).
	got, code, err = r.intercepted("pass.test", r.up.roots, "", "Bearer mine")
	if err != nil || code != 200 || got["auth"] != "Bearer mine" {
		t.Fatalf("passthrough: %v %d %v", got, code, err)
	}
	// A client with its own trust store (or pinning): refused, and the gate says what to use.
	if _, _, err := r.intercepted("api.allowed.test", r.up.roots, "", ""); err == nil {
		t.Fatal("a client that doesn't trust the silo's CA got through")
	}
	for deadline := time.Now().Add(3 * time.Second); !strings.Contains(r.log(), "use deliver: proxy"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no hint in the log:\n%s", r.log())
		}
	}
	if strings.Contains(r.log(), "gh-123") {
		t.Fatal("the secret is in the gate's log")
	}
}

// A restricted silo (an empty EgressPolicy selects it) still reaches its intercepted host, and
// nothing else.
func TestInterceptOfARestrictedSilo(t *testing.T) {
	r := newInjectRig(t, true)
	if got, code, err := r.intercepted("api.allowed.test", r.trust, "", ""); err != nil || code != 200 || got["auth"] != "Bearer gh-123" {
		t.Fatalf("intercept: %v %d %v", got, code, err)
	}
	if _, _, err := r.intercepted("pass.test", r.up.roots, "", ""); err == nil {
		t.Fatal("a restricted silo passed through to another host")
	}
}

// proxy: plain HTTP to the egress proxy, as a forward proxy or a base URL with Host: the proxy
// adds the secret and calls https://HOST, verifying it; no CA in the silo. Hosts the silo doesn't
// proxy, CONNECT and https:// are refused, saying why.
func TestProxy(t *testing.T) {
	r := newInjectRig(t, true) // restricted: the proxied host is reached all the same
	for _, forward := range []bool{true, false} {
		got, code, body := r.proxied(forward, "http://api.proxied.test", "api.proxied.test:80", "fake")
		if code != 200 || got["host"] != "api.proxied.test" {
			t.Fatalf("forward %v: %d %s", forward, code, body)
		}
		r.up.mu.Lock()
		last := r.up.seen[len(r.up.seen)-1]
		r.up.mu.Unlock()
		if last["path"] != "/v1/models" {
			t.Fatalf("forward %v: upstream saw %v", forward, last)
		}
	}
	if _, code, body := r.proxied(true, "http://api.allowed.test", "", ""); code != http.StatusForbidden || !strings.Contains(body, "not a host this silo's secrets are proxied for") {
		t.Fatalf("a host the silo doesn't proxy: %d %s", code, body)
	}
	if _, code, body := r.proxied(false, "", "evil.test", ""); code != http.StatusForbidden {
		t.Fatalf("a base URL for another host: %d %s", code, body)
	}
	c, err := net.Dial("tcp", r.proxy)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(c, "CONNECT api.proxied.test:443 HTTP/1.1\r\nHost: api.proxied.test:443\r\n\r\n")
	b := make([]byte, 64)
	n, _ := c.Read(b)
	_ = c.Close()
	if !strings.Contains(string(b[:n]), "405") {
		t.Fatalf("CONNECT: %q", b[:n])
	}
	if strings.Contains(r.log(), "ai-456") {
		t.Fatal("the secret is in the log")
	}
}

// What the proxy adds reaches the host: x-api-key, the silo's own value replaced.
func TestProxyAddsTheHeader(t *testing.T) {
	r := newInjectRig(t, false)
	_, code, body := r.proxied(false, "", "api.proxied.test", "fake")
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	r.up.mu.Lock()
	last := r.up.seen[len(r.up.seen)-1]
	r.up.mu.Unlock()
	if last["apikey"] != "ai-456" {
		t.Fatalf("the upstream got x-api-key %q", last["apikey"])
	}
}

// A base URL that names the host in its path (http://169.254.42.1:3128/proxy/HOST/…, what an SDK's
// base-URL setting can say) is the same as Host: HOST; another host there is refused as ever.
func TestProxyHostInThePath(t *testing.T) {
	r := newInjectRig(t, false)
	get := func(path string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, "http://"+r.proxy+path, nil)
		req.Host = "169.254.42.1:3128"
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/proxy/api.proxied.test/v1/models"); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	r.up.mu.Lock()
	last := r.up.seen[len(r.up.seen)-1]
	r.up.mu.Unlock()
	if last["apikey"] != "ai-456" || last["path"] != "/v1/models" {
		t.Fatalf("the upstream got %v", last)
	}
	if code, _ := get("/proxy/other.blocked.test/v1/models"); code != http.StatusForbidden {
		t.Fatalf("another host in the path: %d", code)
	}
}

// Approval on proxy and intercept: each request is asked about, with its method, host and path,
// and a no refuses it without the secret.
func TestInjectionsAskFirst(t *testing.T) {
	r := newInjectRig(t, false)
	r.mu.Lock()
	r.approval, r.answer = true, errors.New("denied by bob")
	r.mu.Unlock()
	if _, code, err := r.intercepted("api.allowed.test", r.trust, "", ""); err != nil || code != http.StatusForbidden {
		t.Fatalf("denied intercept: %d %v", code, err)
	}
	if _, code, body := r.proxied(true, "http://api.proxied.test", "", ""); code != http.StatusForbidden || !strings.Contains(body, "denied by bob") {
		t.Fatalf("denied proxy: %d %s", code, body)
	}
	r.mu.Lock()
	r.answer = nil
	r.mu.Unlock()
	if got, code, err := r.intercepted("api.allowed.test", r.trust, "", ""); err != nil || code != 200 || got["auth"] != "Bearer gh-123" {
		t.Fatalf("approved intercept: %v %d %v", got, code, err)
	}
	r.mu.Lock()
	asked := strings.Join(r.asked, "|")
	r.mu.Unlock()
	for _, want := range []string{"dev/agent intercept gh GET api.allowed.test/v1/models", "dev/agent proxy ai GET api.proxied.test/v1/models"} {
		if !strings.Contains(asked, want) {
			t.Errorf("not asked %q: %s", want, asked)
		}
	}
}

// The proxy's and gate's own dial for a silo no policy selects (its proxy and intercept hosts)
// follows the silo's floor: a private address or another host's is the other side's to refuse;
// link-local, loopback and the cluster's ranges, and this host's own addresses, are never dialled.
// A selected silo keeps the stricter rule (a private address only when a policy names it).
func TestTheGatesDialFollowsTheSilosFloor(t *testing.T) {
	g := &Gate{Own: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("198.51.100.10")} }}
	open, closed := Policy{}, Policy{Restricted: true}
	for addr, ok := range map[string]bool{"10.0.0.5": true, "192.168.1.1": true, "203.0.113.9": true,
		"198.51.100.10": false, "169.254.169.254": false, "127.0.0.1": false, "10.64.0.7": false} {
		if err := g.refused(open, netip.MustParseAddr(addr), 443); (err == nil) != ok {
			t.Errorf("open silo, %s: %v", addr, err)
		}
	}
	if err := g.refused(closed, netip.MustParseAddr("10.0.0.5"), 443); err == nil {
		t.Error("a selected silo's name led to a private address no policy names")
	}
}

// A client's refusal of the intercept certificate, as each kind of client says it: an alert Go
// reads (a Go client, OpenSSL on TLS 1.2), and OpenSSL on TLS 1.3, whose alert comes in the clear
// and reads as "bad record MAC". Anything else in a handshake isn't a refusal.
func TestIsCertRefused(t *testing.T) {
	for err, want := range map[error]bool{
		errors.New("remote error: tls: unknown certificate authority"): true,
		errors.New("remote error: tls: bad certificate"):               true,
		errors.New("local error: tls: bad record MAC"):                 true, // curl on TLS 1.3, seen on Lima
		errors.New("EOF"): false,
		errors.New("tls: client offered only unsupported versions"): false,
	} {
		if got := isCertRefused(err); got != want {
			t.Errorf("%v: %v, want %v", err, got, want)
		}
	}
}
