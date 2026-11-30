package apiserver

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/store"
)

// Agents dial out to the control plane and keep one connection open (research E020): the API
// server opens a multiplexed stream on it for each `kvo exec`, so hosts need no inbound port and
// can sit behind NAT.
//
//	GET  /agent/connect?host=NAME                         (Upgrade: kevaso-tunnel) an agent registers
//	POST /apis/kevaso/v1/namespaces/NS/silos/NAME/exec    (Upgrade: kevaso-exec)   relayed to that host

type tunnels struct {
	mu   sync.Mutex
	sess map[string]*yamux.Session
}

func (t *tunnels) set(host string, s *yamux.Session) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if old, ok := t.sess[host]; ok && old != s {
		_ = old.Close() // a reconnect replaces the old session
	}
	t.sess[host] = s
}

func (t *tunnels) drop(host string, s *yamux.Session) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sess[host] == s {
		delete(t.sess, host)
	}
}

func (t *tunnels) close(host string) {
	t.mu.Lock()
	s := t.sess[host]
	delete(t.sess, host)
	t.mu.Unlock()
	if s != nil {
		_ = s.Close()
	}
}

func (t *tunnels) get(host string) *yamux.Session {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.sess[host]
	if s != nil && s.IsClosed() {
		delete(t.sess, host)
		return nil
	}
	return s
}

func yamuxConfig() *yamux.Config {
	c := yamux.DefaultConfig()
	c.LogOutput = io.Discard
	return c
}

// hijack answers 101 Switching Protocols and returns the raw connection. The 101 carries every
// header already set on w (the control plane's stamp among them, controlplane.withControlPlane):
// a hijacked answer bypasses the server's own header writing, and a worker's client judges an
// upgrade's answer like any other (K-071: an unstamped one made every tunnel NotYet).
func hijack(w http.ResponseWriter, proto string) (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, nil, errf(http.StatusHTTPVersionNotSupported, "HTTPVersionNotSupported", "streams need HTTP/1.1")
	}
	h := w.Header().Clone()
	h.Del("Content-Type")
	h.Del("Content-Length")
	h.Set("Upgrade", proto)
	h.Set("Connection", "Upgrade")
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, nil, err
	}
	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	_ = h.Write(rw)
	_, _ = rw.WriteString("\r\n")
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, rw, nil
}

// bufConn reads through the hijack's buffered reader (it may hold bytes already).
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// agentConnect: a host's agent registers its tunnel. A host certificate may register only itself;
// the in-process agent (Component) registers its own host.
func (s *Server) agentConnect(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if host == "" || !strings.EqualFold(r.Header.Get("Upgrade"), "kevaso-tunnel") {
		writeErr(w, errf(http.StatusBadRequest, "BadRequest", "want Upgrade: kevaso-tunnel and ?host="))
		return
	}
	if s.auth != nil {
		id, _ := IdentityFrom(r.Context())
		if id != LocalAdmin && id != Component && (id.Type != "host" || id.Name != host) {
			writeErr(w, errf(http.StatusForbidden, "Forbidden", "%s may not connect as host %s", id, host))
			return
		}
	}
	conn, rw, err := hijack(w, "kevaso-tunnel")
	if err != nil {
		writeErr(w, err)
		return
	}
	// The control plane is the yamux client: it opens streams into the agent.
	sess, err := yamux.Client(bufConn{Conn: conn, r: rw.Reader}, yamuxConfig())
	if err != nil {
		_ = conn.Close()
		return
	}
	s.tunnels.set(host, sess)
	go func() {
		select {
		case <-r.Context().Done(): // this host was removed, on this member or another
			_ = sess.Close()
		case <-sess.CloseChan():
		}
	}()
	<-sess.CloseChan()
	s.tunnels.drop(host, sess)
}

// siloExec relays a `kvo exec` to the silo's host over its agent's tunnel.
func (s *Server) siloExec(w http.ResponseWriter, r *http.Request, ns, name string) {
	// authorize (in wrap) already allowed only cluster admins and control-plane hosts.
	if r.Method != http.MethodPost || !strings.EqualFold(r.Header.Get("Upgrade"), "kevaso-exec") {
		writeErr(w, errf(http.StatusBadRequest, "BadRequest", "want POST with Upgrade: kevaso-exec"))
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var req client.ExecRequest
	if err := json.Unmarshal(body, &req); err != nil || len(req.Command) == 0 {
		writeErr(w, errf(http.StatusBadRequest, "BadRequest", "body: want {\"command\": [...]}"))
		return
	}
	s.siloStream(w, r, ns, name, client.ExecHeader{Command: req.Command, TTY: req.TTY, Rows: req.Rows, Cols: req.Cols}, 0)
}

// siloStream runs h (its command and terminal) in a silo over its host's tunnel and relays the
// stream: bytes as they are, or, with limit, frames, ending the stream once either way's data is
// over limit.
func (s *Server) siloStream(w http.ResponseWriter, r *http.Request, ns, name string, h client.ExecHeader, limit int64) {
	o, err := s.store.Get(r.Context(), store.Key{Kind: "Silo", Namespace: ns, Name: name})
	if err != nil {
		writeErr(w, err)
		return
	}
	obj, _, err := v1.Decode(o.Data)
	if err != nil {
		writeErr(w, err)
		return
	}
	silo := obj.(*v1.Silo)
	if silo.Status.Host == "" {
		writeErr(w, errf(http.StatusConflict, "NotScheduled", "silo %s/%s isn't on a host yet", ns, name))
		return
	}
	sess := s.tunnels.get(silo.Status.Host)
	if sess == nil {
		writeErr(w, errf(http.StatusServiceUnavailable, "HostNotConnected", "host %s's agent isn't connected", silo.Status.Host))
		return
	}
	stream, err := sess.Open()
	if err != nil {
		writeErr(w, errf(http.StatusServiceUnavailable, "HostNotConnected", "host %s: %v", silo.Status.Host, err))
		return
	}
	defer func() { _ = stream.Close() }()
	h.Namespace, h.Name, h.UID, h.Runtime = ns, name, silo.UID, silo.Spec.Runtime
	hdr, _ := json.Marshal(h)
	if _, err := stream.Write(append(hdr, '\n')); err != nil {
		writeErr(w, err)
		return
	}
	conn, rw, err := hijack(w, "kevaso-exec")
	if err != nil {
		writeErr(w, err)
		return
	}
	defer func() { _ = conn.Close() }()
	s.relay(conn, rw.Reader, stream, limit, fmt.Sprintf("%s/%s on %s (%s)", ns, name, silo.Status.Host, h.Command[0]))
}

// DialDriver opens a stream to provider's controller side on host, through the host's tunnel
// (the agent splices it to the side's socket): the leader's way to a side placed on workers.
func (s *Server) DialDriver(ctx context.Context, host, provider string) (net.Conn, error) {
	sess := s.tunnels.get(host)
	if sess == nil {
		return nil, fmt.Errorf("host %s's agent isn't connected", host)
	}
	stream, err := sess.Open()
	if err != nil {
		return nil, fmt.Errorf("host %s: %v", host, err)
	}
	hdr, _ := json.Marshal(client.ExecHeader{Op: client.OpDriver, Provider: provider})
	if d, ok := ctx.Deadline(); ok {
		_ = stream.SetWriteDeadline(d)
	}
	if _, err := stream.Write(append(hdr, '\n')); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("host %s: %v", host, err)
	}
	_ = stream.SetWriteDeadline(time.Time{})
	return stream, nil
}
