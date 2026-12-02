package gate

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	v1 "kevaso.com/core/api/v1"
)

// Injection is a header to set for a host (proxy or intercept).
type Injection struct {
	Header, Value string
	// Approval: every request first needs a person's yes (design §8.7); Secret names it.
	Approval bool
	Secret   string
}

// setInjectedHeaders replaces each injected header. The silo's own value for that header never goes out.
func setInjectedHeaders(h http.Header, ins []Injection) {
	for _, in := range ins {
		h.Del(in.Header)
		h.Set(in.Header, in.Value)
	}
}

// PinningHint is what the gate says when a silo's client refuses the intercepted certificate: it
// pins its host's certificate or keeps a trust store of its own, so intercept can't serve it.
const PinningHint = "the client refused Kevaso's intercept certificate (it pins the host's certificate, or trusts its own CA list, not the silo's): intercept can't serve it; use deliver: proxy (plain HTTP to the egress proxy, which calls the host), broker (the silo fetches the secret) or env"

// upstreamFor is the HTTP client side that calls host for the silo: the gate's own dialer (every
// address checked, as for a name rule), the real host's certificate verified.
func (g *Gate) upstreamFor(p Policy, host string) *http.Transport {
	return &http.Transport{
		DialContext:       func(ctx context.Context, _, addr string) (net.Conn, error) { return g.dial(ctx, p, addr, true) },
		TLSClientConfig:   &tls.Config{RootCAs: g.Upstream, MinVersion: tls.VersionTLS12, ServerName: host},
		ForceAttemptHTTP2: true,
	}
}

// addAndCall serves one request of the silo for host: it may only be for host (no domain
// fronting), every header that needs a person's yes is asked for, then the headers are added and
// the request goes to https://host[:port] through transport.
func (g *Gate) addAndCall(p Policy, mode, host, target string, ins []Injection, failed error, transport http.RoundTripper) http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host, r.Out.Host = "https", target, host
			r.Out.Header.Del("Proxy-Authorization")
			r.Out.Header.Del("Proxy-Connection")
			setInjectedHeaders(r.Out.Header, ins)
		},
		Transport: transport,
		// The silo is told why (a target refused, the host unreachable), never a bare 502.
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			g.log("gate: BLOCKED %s %s %s %s%s: %v", mode, p.Key, r.Method, host, r.URL.Path, err)
			http.Error(w, "egress "+mode+": "+err.Error(), http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failed != nil {
			http.Error(w, "egress "+mode+": the secret for "+host+" can't be added: "+failed.Error(), http.StatusServiceUnavailable)
			return
		}
		for _, in := range ins {
			if !in.Approval {
				continue
			}
			var err error
			if g.Ask == nil {
				err = errors.New("this gate can't ask for approvals")
			} else {
				err = g.Ask(r.Context(), p.Key, mode, in.Secret, host, r.Method, r.URL.Path)
			}
			if err != nil {
				g.log("gate: BLOCKED %s %s %s %s%s: %v", mode, p.Key, r.Method, host, r.URL.Path, err)
				http.Error(w, "egress needs a person's yes: "+err.Error(), http.StatusForbidden)
				return
			}
		}
		var headers []string
		for _, in := range ins {
			headers = append(headers, in.Header)
		}
		g.log("gate: ALLOWED %s %s %s %s%s (%s added)", mode, p.Key, r.Method, host, r.URL.Path, strings.Join(headers, ", "))
		proxy.ServeHTTP(w, r)
	})
}

// intercept ends TLS for sni with the silo's own intercept CA and serves each request with the
// secret added (deliver: intercept).
func (g *Gate) intercept(ctx context.Context, c net.Conn, hello []byte, p Policy, sni string, dst netip.AddrPort) {
	var inj map[string][]Injection
	failed := errors.New("this gate has no injections")
	if g.Injections != nil {
		inj, failed = g.Injections(ctx, p.Key, "intercept")
	}
	if failed != nil {
		g.log("gate: BLOCKED intercept %s → %s: the secret can't be added: %v", p.Key, sni, failed)
	}
	ins := inj[sni]
	if failed == nil && len(ins) == 0 { // named, but the secret isn't there (no value yet, or not allowed)
		g.log("gate: BLOCKED intercept %s → %s: no secret to add", p.Key, sni)
		return
	}
	if g.CAs == nil {
		g.log("gate: BLOCKED intercept %s → %s: this gate has no intercept CAs", p.Key, sni)
		return
	}
	leaf, err := g.CAs.Leaf(p.UID, sni)
	if err != nil {
		g.log("gate: BLOCKED intercept %s → %s: %v", p.Key, sni, err)
		return
	}
	tc := tls.Server(&replayConn{Conn: c, r: io.MultiReader(bytes.NewReader(hello), c)}, &tls.Config{
		// HTTP/1.1 towards the silo (the gate serves this one connection itself); upstream may use h2.
		Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		if isCertRefused(err) {
			g.log("gate: BLOCKED intercept %s → %s: %s (%v)", p.Key, sni, PinningHint, err)
		} else {
			g.log("gate: %s: handshake for %s: %v", p.Key, sni, err)
		}
		return
	}
	target := sni
	if dst.Port() != 443 {
		target = net.JoinHostPort(sni, strconv.Itoa(int(dst.Port())))
	}
	transport := g.upstreamFor(p, sni)
	defer transport.CloseIdleConnections()
	serve := g.addAndCall(p, "intercept", sni, target, ins, failed, transport)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOf(r.Host) != sni { // domain fronting: the request is for another host than the TLS name
			g.log("gate: BLOCKED intercept %s: Host %q over TLS for %q", p.Key, r.Host, sni)
			http.Error(w, "egress not allowed", http.StatusForbidden)
			return
		}
		serve.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 30 * time.Second}
	_ = srv.Serve(newOneConn(tc)) // returns once the silo closes the connection
}

// isCertRefused reports a client's TLS alert for a certificate it won't accept (bad, unknown CA,
// unsupported), what a pinning client or one with its own trust store sends. An OpenSSL client on
// TLS 1.3 (curl) refuses the certificate before it encrypts anything of its own, so its alert
// arrives in the clear, where the handshake expects an encrypted record: Go reads it as "bad
// record MAC". In the handshake, that is the same refusal.
func isCertRefused(err error) bool {
	var a tls.AlertError
	if errors.As(err, &a) {
		switch uint8(a) {
		case 42, 43, 44, 45, 46, 48: // bad, unsupported, revoked, expired, unknown certificate, unknown CA
			return true
		}
	}
	s := err.Error()
	return strings.Contains(s, "bad certificate") || strings.Contains(s, "unknown certificate authority") || strings.Contains(s, "certificate unknown") ||
		strings.Contains(s, "bad record MAC")
}

// hostOf is a Host header's host, lower-case, without its port.
func hostOf(h string) string {
	h = strings.ToLower(h)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.TrimSuffix(h, ".")
}

// ── the egress proxy (deliver: proxy) ────────────────────────────────────────

// ServeProxy serves the egress proxy on l until it closes: plain HTTP from the silos on this host,
// as a forward proxy (HTTP_PROXY: an absolute http://HOST/… request), at a base URL (the request
// for /…, with Host: HOST), or at a base URL that names the host in its path
// (http://169.254.42.1:3128/proxy/HOST/…, what an SDK's base-URL setting can say). Each request may only be for a host the silo proxies a secret for; the
// proxy adds it and calls https://HOST itself, verifying its certificate. No CA in the silo.
func (g *Gate) ServeProxy(ctx context.Context, l net.Listener) error {
	srv := &http.Server{Handler: http.HandlerFunc(g.serveProxy), ReadHeaderTimeout: 30 * time.Second,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	return srv.Serve(l)
}

func (g *Gate) serveProxy(w http.ResponseWriter, r *http.Request) {
	src, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		http.Error(w, "egress proxy: no address", http.StatusForbidden)
		return
	}
	p, ok := g.Silo(src.Addr().Unmap())
	if !ok {
		g.log("gate: BLOCKED proxy %s: not a silo on this host", src)
		http.Error(w, "egress proxy: not a silo of this host", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodConnect {
		http.Error(w, "egress proxy: CONNECT tunnels TLS the proxy can't add a secret to: send plain http://HOST requests (the proxy calls https://HOST)", http.StatusMethodNotAllowed)
		return
	}
	host := hostOf(r.Host)
	if r.URL.IsAbs() {
		if r.URL.Scheme != "http" {
			http.Error(w, "egress proxy: send http://"+r.URL.Host+" (the proxy calls https itself)", http.StatusBadRequest)
			return
		}
		host = hostOf(r.URL.Host)
	} else if rest, ok := strings.CutPrefix(r.URL.Path, "/proxy/"); ok && host == v1.ProxyAddress {
		var path string
		host, path, _ = strings.Cut(rest, "/")
		host, r.URL.Path, r.URL.RawPath = hostOf(host), "/"+path, ""
	}
	g.ProxyFor(w, r, p, host)
}

// ProxyFor serves one request of the silo whose policy is p as the egress proxy for host: only a
// host its proxy entries name; the secret added, https://HOST called. The sandbox endpoint calls it
// for an OpenShell silo, which it knows by its token, not its address. r.URL is the request's
// path (and query) on host.
func (g *Gate) ProxyFor(w http.ResponseWriter, r *http.Request, p Policy, host string) {
	if !p.Proxy[host] {
		g.log("gate: BLOCKED proxy %s → %q: no proxy entry of the silo names it", p.Key, host)
		http.Error(w, fmt.Sprintf("egress proxy: %q is not a host this silo's secrets are proxied for", host), http.StatusForbidden)
		return
	}
	var inj map[string][]Injection
	failed := errors.New("this proxy has no injections")
	if g.Injections != nil {
		inj, failed = g.Injections(r.Context(), p.Key, "proxy")
	}
	ins := inj[host]
	if failed == nil && len(ins) == 0 {
		http.Error(w, "egress proxy: no secret to add for "+host+" now (no value yet, or the secret doesn't allow proxy)", http.StatusServiceUnavailable)
		return
	}
	r.URL.Scheme, r.URL.Host = "", "" // what Rewrite sets
	transport := g.upstreamFor(p, host)
	defer transport.CloseIdleConnections()
	g.addAndCall(p, "proxy", host, host, ins, failed, transport).ServeHTTP(w, r)
}

// replayConn reads from r (the recorded hello, then the connection).
type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// ── one connection as a listener ─────────────────────────────────────────────

type oneConn struct {
	c    net.Conn
	once sync.Once
	done chan struct{}
}

func newOneConn(c net.Conn) *oneConn {
	return &oneConn{c: &closeNotify{Conn: c}, done: make(chan struct{})}
}

type closeNotify struct {
	net.Conn
	once sync.Once
	l    *oneConn
}

func (o *oneConn) Accept() (net.Conn, error) {
	var c net.Conn
	o.once.Do(func() {
		cn := o.c.(*closeNotify)
		cn.l = o
		c = cn
	})
	if c != nil {
		return c, nil
	}
	<-o.done
	return nil, net.ErrClosed
}

func (c *closeNotify) Close() error {
	c.once.Do(func() { close(c.l.done) })
	return c.Conn.Close()
}

func (o *oneConn) Close() error   { return nil }
func (o *oneConn) Addr() net.Addr { return o.c.LocalAddr() }
