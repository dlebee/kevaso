package agent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
)

// The sandbox endpoint (OpenShell): an OpenShell sandbox has no network card, and OpenShell never
// lets it reach link-local, so it can't reach the local endpoint at 169.254.42.1. It reaches its
// host's endpoint and egress proxy at https://10.66.0.1:15443 instead (v1.SandboxEndpointAddress,
// on a dummy interface of the host's own), through OpenShell's proxy, which adds the silo's
// identity token (v1.TokenHeader) in place of the placeholder its programs send
// ($KEVASO_TOKEN): an OpenShell provider of the silo's own holds the token, and the sandbox never
// does (research E033). The token is HMAC(host key, silo UID): the same after a restart of
// kevasod, different on every host and for every silo.

// SiloToken is silo uid's identity token on this host.
func (a *Agent) SiloToken(uid string) string {
	m := hmac.New(sha256.New, a.IdentityKey)
	m.Write([]byte("kevaso sandbox identity\x00" + uid))
	return hex.EncodeToString(m.Sum(nil))
}

// RegisterToken says that requests carrying token are silo id's.
func (e *Endpoint) RegisterToken(token string, id kri.ID) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.byToken == nil {
		e.byToken = map[[32]byte]kri.ID{}
	}
	for t, cur := range e.byToken {
		if cur.UID == id.UID {
			delete(e.byToken, t)
		}
	}
	e.byToken[sha256.Sum256([]byte(token))] = id
}

// UnregisterToken forgets silo uid's token.
func (e *Endpoint) UnregisterToken(uid string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for t, cur := range e.byToken {
		if cur.UID == uid {
			delete(e.byToken, t)
		}
	}
}

// ByToken identifies a request by the token in its v1.TokenHeader (the sandbox endpoint's
// Identify). A missing or unknown token is no silo.
func (e *Endpoint) ByToken(r *http.Request) (kri.ID, bool) {
	tok := r.Header.Get(v1.TokenHeader)
	if tok == "" || strings.HasPrefix(tok, "openshell:") { // a placeholder OpenShell didn't swap
		return kri.ID{}, false
	}
	h := sha256.Sum256([]byte(tok))
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, id := range e.byToken {
		if subtle.ConstantTimeCompare(k[:], h[:]) == 1 {
			return id, true
		}
	}
	return kri.ID{}, false
}

// SandboxHosts are the Host headers the sandbox endpoint takes.
func SandboxHosts() []string {
	return []string{v1.SandboxEndpointAddress + ":" + strconv.Itoa(v1.SandboxEndpointPort)}
}

// ServeTLS serves the endpoint over TLS on addr until ctx ends, listening again every 5s until
// it can (the address may not be on its interface yet).
func (e *Endpoint) ServeTLS(ctx context.Context, addr string, cfg *tls.Config) {
	srv := e.Server()
	srv.TLSConfig = cfg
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
		e.log("sandbox endpoint for OpenShell silos on %s", addr)
		if err := srv.Serve(tls.NewListener(l, cfg)); err != nil && !errors.Is(err, http.ErrServerClosed) {
			e.log("sandbox endpoint: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// identityCredential is the OpenShell credential that carries silo s's identity token to its
// host's sandbox endpoint (nil when the silo needs no endpoint, or this host serves none).
func (a *Agent) identityCredential(s *v1.Silo) *kri.Credential {
	if a.SandboxEndpointTLS == nil || len(a.IdentityKey) == 0 || !needsSandboxEndpoint(s) {
		return nil
	}
	return &kri.Credential{Name: "kevaso-identity", Env: v1.TokenEnv, Host: v1.SandboxEndpointAddress, Port: v1.SandboxEndpointPort,
		Header: v1.TokenHeader, Value: []byte(a.SiloToken(s.UID)), Version: 1}
}

// needsSandboxEndpoint: the silo asks its host for something (the local endpoint's reasons) or
// sends requests to proxy.
func needsSandboxEndpoint(s *v1.Silo) bool {
	if v1.NeedsEndpoint(s) {
		return true
	}
	for _, e := range s.Spec.Secrets {
		if e.Delivery() == v1.DeliverProxy {
			return true
		}
	}
	return false
}
