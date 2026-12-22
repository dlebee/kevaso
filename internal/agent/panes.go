package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"sync"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/panes"
	"kevaso.com/core/sdk/kri"
)

// Panes a silo pushes to its host (design §10.1, ADR 0014). Reports go to POST /v1/panes
// ({"panes": [...]}, application/json) and an HTML pane's bundle to
// PUT /v1/panes/bundles/sha256:HEX, on the host's local endpoint, or on the sandbox endpoint for
// an OpenShell silo. Who is pushing is where the request arrived (ADR 0009 §1), or the identity
// token on the sandbox endpoint: nothing in the body is identity, so a report's Silo and SiloUID
// are cleared and the relay names the silo the endpoint already identified. The body is untrusted
// and read within the panes limits (how big one push may be, how big a bundle may be, maxPanes,
// and Check). Too much, too often or wrong cuts the silo off, first for a minute, then twice as
// long, up to 15 minutes. Its panes go stale on their TTL, a minute when a report gives none.
// Its Panes condition says why. The control plane being unreachable, or refusing a report, is
// not a cut-off: the silo tries again.

// Variables for tests. A cut-off lasts paneCutOffFirst, then twice as long, up to paneCutOffMax.
// paneRelayTimeout and paneStatusTimeout bound the calls made while a silo's lock is held.
var (
	paneCutOffFirst   = time.Minute
	paneCutOffMax     = 15 * time.Minute
	paneRelayTimeout  = 10 * time.Second
	paneStatusTimeout = 10 * time.Second
)

// PaneInbox takes the pane reports and bundles a host's silos push to its local endpoint, or
// to the sandbox endpoint for OpenShell silos (design §10.1, ADR 0014).
type PaneInbox struct {
	Client   *client.Client
	HostName string
	Clock    clock.Clock
	Limits   panes.Limits // zero: panes.Defaults
	// Silo is the silo the id names, as this host knows it now (its spec.panes); false: none here.
	Silo func(id kri.ID) (*v1.Silo, bool)
	// OnState hears how a silo's pushes go: ok, else its Panes condition's reason and message.
	// True: the state was recorded.
	OnState func(s *v1.Silo, ok bool, reason, msg string) bool

	mu     sync.Mutex
	bySilo map[string]*paneSilo // by silo uid
}

// paneSilo is one silo's push state. One push at a time.
type paneSilo struct {
	mu       sync.Mutex
	bucket   panes.Bucket
	sent     map[string]sentPane // by pane name
	cutUntil time.Time
	backoff  time.Duration
	why      string
	lastOK   *bool
}

type sentPane struct {
	hash [32]byte
	at   time.Time
	ttl  time.Duration
}

// Forget drops a silo's push state. A nil inbox does nothing.
func (p *PaneInbox) Forget(uid string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.bySilo, uid)
}

// ServeReports is POST /v1/panes. Success is 204 No Content.
func (p *PaneInbox) ServeReports(w http.ResponseWriter, r *http.Request, id kri.ID) {
	s, ps, ok := p.begin(w, id)
	if !ok {
		return
	}
	defer ps.mu.Unlock()
	// A wrong type is not a cut-off: nothing was read.
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		endpointFail(w, http.StatusUnsupportedMediaType, "send Content-Type: application/json")
		return
	}
	cfg, l := s.Spec.Panes, p.limits()
	maxN := panes.MaxPush(cfg, l)
	body, err := readLimited(w, r.Body, maxN)
	if err != nil {
		var too *http.MaxBytesError
		if errors.As(err, &too) {
			p.cutOff(w, ps, s, http.StatusRequestEntityTooLarge, fmt.Sprintf("more than %d bytes", maxN))
			return
		}
		p.cutOff(w, ps, s, http.StatusBadRequest, fmt.Sprintf("the body isn't {\"panes\": [...]}: %v", err))
		return
	}
	var list v1.PaneList
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&list); err != nil {
		p.cutOff(w, ps, s, http.StatusBadRequest, fmt.Sprintf("the body isn't {\"panes\": [...]}: %v", err))
		return
	}
	if dec.More() {
		p.cutOff(w, ps, s, http.StatusBadRequest, `the body isn't {"panes": [...]}: more after it`)
		return
	}
	maxPanes := panes.MaxPanes(cfg)
	if len(list.Panes) > maxPanes {
		p.cutOff(w, ps, s, http.StatusRequestEntityTooLarge, fmt.Sprintf("%d panes, at most %d (spec.panes.maxPanes)", len(list.Panes), maxPanes))
		return
	}
	var names []string
	seen := map[string]bool{}
	for i := range list.Panes {
		rep := &list.Panes[i]
		rep.Silo, rep.SiloUID = "", ""
		if seen[rep.Pane] {
			p.cutOff(w, ps, s, http.StatusBadRequest, fmt.Sprintf("pane %q twice", rep.Pane))
			return
		}
		seen[rep.Pane] = true
		if rep.TTL == "" {
			rep.TTL = min(panes.DefaultTTL, l.MaxTTL).String()
		}
		if err := panes.Check(cfg, *rep, names, l); err != nil {
			status := http.StatusBadRequest
			switch {
			case errors.Is(err, panes.ErrKind):
				status = http.StatusForbidden
			case errors.Is(err, panes.ErrTooMany), errors.Is(err, panes.ErrLimit):
				status = http.StatusRequestEntityTooLarge
			}
			p.cutOff(w, ps, s, status, fmt.Sprintf("pane %q: %v", rep.Pane, err))
			return
		}
		names = append(names, rep.Pane)
	}
	// One token per report. An empty push still costs one. All of them, before anything is relayed.
	now := p.now()
	for range max(1, len(list.Panes)) {
		var took bool
		ps.bucket, took = panes.Take(ps.bucket, l, now)
		if !took {
			p.cutOff(w, ps, s, http.StatusTooManyRequests, fmt.Sprintf("pushing faster than %g reports a second", l.Rate))
			return
		}
	}
	if ps.sent == nil {
		ps.sent = map[string]sentPane{}
	}
	for _, rep := range list.Panes {
		b, _ := json.Marshal(rep)
		h := sha256.Sum256(b)
		ttl, _ := time.ParseDuration(rep.TTL)
		at := p.now()
		if last, ok := ps.sent[rep.Pane]; ok && last.hash == h && at.Sub(last.at) < ttl/2 {
			continue // unchanged, and not yet halfway to going stale
		}
		one := rep
		if !p.relay(w, r, s, client.BrokerRequest{Op: client.OpPane, Pane: &one}, rep.Pane) {
			return
		}
		ps.sent[rep.Pane] = sentPane{hash: h, at: at, ttl: ttl}
	}
	p.pushed(w, ps, s)
}

// ServeBundle is PUT /v1/panes/bundles/sha256:HEX. digest already matches that form.
// Success is 204 No Content.
func (p *PaneInbox) ServeBundle(w http.ResponseWriter, r *http.Request, id kri.ID, digest string) {
	s, ps, ok := p.begin(w, id)
	if !ok {
		return
	}
	defer ps.mu.Unlock()
	cfg, l := s.Spec.Panes, p.limits()
	if !panes.Allowed(cfg, v1.PaneHTML) {
		p.cutOff(w, ps, s, http.StatusForbidden, "html panes aren't allowed for this silo (spec.panes.allow)")
		return
	}
	body, err := readLimited(w, r.Body, int64(l.MaxBundle))
	if err != nil {
		var too *http.MaxBytesError
		if errors.As(err, &too) {
			p.cutOff(w, ps, s, http.StatusRequestEntityTooLarge, fmt.Sprintf("bundle is more than %d bytes", l.MaxBundle))
			return
		}
		p.cutOff(w, ps, s, http.StatusBadRequest, fmt.Sprintf("bundle: %v", err))
		return
	}
	if err := panes.CheckBundle(digest, body, l); err != nil {
		if errors.Is(err, panes.ErrDigest) {
			p.cutOff(w, ps, s, http.StatusBadRequest, fmt.Sprintf("bundle: its sha256 isn't %s", digest))
			return
		}
		status := http.StatusBadRequest
		if errors.Is(err, panes.ErrLimit) {
			status = http.StatusRequestEntityTooLarge
		}
		p.cutOff(w, ps, s, status, err.Error())
		return
	}
	var took bool
	ps.bucket, took = panes.Take(ps.bucket, l, p.now())
	if !took {
		p.cutOff(w, ps, s, http.StatusTooManyRequests, fmt.Sprintf("pushing faster than %g reports a second", l.Rate))
		return
	}
	// Every accepted PUT is relayed. The control plane keeps only a few bundles per silo and
	// deletes older ones, so a digest it had can be gone.
	if !p.relay(w, r, s, client.BrokerRequest{Op: client.OpPaneBundle, Payload: body}, "") {
		return
	}
	p.pushed(w, ps, s)
}

// begin resolves the silo and locks its state. False: the response is already written
// and the lock is not held.
func (p *PaneInbox) begin(w http.ResponseWriter, id kri.ID) (*v1.Silo, *paneSilo, bool) {
	s, ok := p.Silo(id)
	if !ok || s == nil || s.UID != id.UID {
		endpointFail(w, http.StatusNotFound, "no such silo on this host")
		return nil, nil, false
	}
	if !s.Spec.Panes.On() {
		endpointFail(w, http.StatusForbidden, "panes are off for this silo: add spec.panes to push them")
		return nil, nil, false
	}
	ps := p.siloState(s.UID)
	ps.mu.Lock()
	if now := p.now(); now.Before(ps.cutUntil) {
		secs := retryAfter(ps.cutUntil.Sub(now))
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		endpointFail(w, http.StatusTooManyRequests, fmt.Sprintf("cut off for %s: %s", time.Duration(secs)*time.Second, ps.why))
		ps.mu.Unlock()
		return nil, nil, false
	}
	return s, ps, true
}

func (p *PaneInbox) siloState(uid string) *paneSilo {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bySilo == nil {
		p.bySilo = map[string]*paneSilo{}
	}
	ps := p.bySilo[uid]
	if ps == nil {
		ps = &paneSilo{}
		p.bySilo[uid] = ps
	}
	return ps
}

// cutOff refuses this push and the ones after it, for longer each time, up to paneCutOffMax.
func (p *PaneInbox) cutOff(w http.ResponseWriter, ps *paneSilo, s *v1.Silo, status int, msg string) {
	if ps.backoff == 0 {
		ps.backoff = paneCutOffFirst
	} else {
		ps.backoff = min(2*ps.backoff, paneCutOffMax)
	}
	ps.cutUntil = p.now().Add(ps.backoff)
	ps.why = msg
	ps.state(p, s, false, "CutOff", fmt.Sprintf("%s: refused for %s, its panes go stale", msg, ps.backoff))
	endpointFail(w, status, msg)
}

// pushed is a push the control plane accepted.
func (p *PaneInbox) pushed(w http.ResponseWriter, ps *paneSilo, s *v1.Silo) {
	ps.backoff = 0
	ps.state(p, s, true, "Pushed", "")
	w.WriteHeader(http.StatusNoContent)
}

// state tells OnState when the outcome changes, and on every failure. lastOK moves only when
// that was recorded (OnState is nil, or it returns true), so a write that failed is tried again.
func (ps *paneSilo) state(p *PaneInbox, s *v1.Silo, ok bool, reason, msg string) {
	if ok && ps.lastOK != nil && *ps.lastOK {
		return
	}
	if p.OnState != nil && !p.OnState(s, ok, reason, msg) {
		return
	}
	v := ok
	ps.lastOK = &v
}

// relay sends one report or bundle. pane is the report's name; empty for a bundle.
// It waits at most paneRelayTimeout. False: the response is written. Neither answer is a cut-off.
func (p *PaneInbox) relay(w http.ResponseWriter, r *http.Request, s *v1.Silo, req client.BrokerRequest, pane string) bool {
	ctx, cancel := context.WithTimeout(r.Context(), paneRelayTimeout)
	defer cancel()
	var resp client.BrokerResponse
	err := p.Client.Call(ctx, http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{
		Namespace: s.Namespace, Name: s.Name, UID: s.UID, Host: p.HostName, Request: req}, &resp)
	if err != nil {
		endpointFail(w, http.StatusServiceUnavailable, "the control plane can't be reached; try again")
		return false
	}
	if resp.Error != "" {
		if pane == "" {
			endpointFail(w, http.StatusConflict, fmt.Sprintf("the control plane refused the bundle: %s", resp.Error))
		} else {
			endpointFail(w, http.StatusConflict, fmt.Sprintf("the control plane refused pane %q: %s", pane, resp.Error))
		}
		return false
	}
	return true
}

func (p *PaneInbox) limits() panes.Limits {
	if p.Limits == (panes.Limits{}) {
		return panes.Defaults
	}
	return p.Limits
}

func (p *PaneInbox) now() time.Time {
	if p.Clock == nil {
		return time.Now()
	}
	return p.Clock.Now()
}

// retryAfter is the whole seconds left, rounded up, at least 1.
func retryAfter(left time.Duration) int {
	secs := int((left + time.Second - 1) / time.Second)
	if secs < 1 {
		return 1
	}
	return secs
}

func readLimited(w http.ResponseWriter, r io.ReadCloser, max int64) ([]byte, error) {
	if r == nil {
		r = http.NoBody
	}
	return io.ReadAll(http.MaxBytesReader(w, r, max))
}

// paneSilo is the silo id names, from this agent's informer, if it is that very silo.
func (a *Agent) paneSilo(id kri.ID) (*v1.Silo, bool) {
	if a.silos == nil {
		return nil, false
	}
	o, ok := a.silos.Get(id.Namespace, id.Name)
	if !ok {
		return nil, false
	}
	s := o.(*v1.Silo)
	if s.UID != id.UID || s.DeletionTimestamp != nil {
		return nil, false
	}
	return s, true
}

// paneState writes the silo's Panes condition, waiting at most paneStatusTimeout.
// It reports whether that write landed (setStatus's error is nil).
func (a *Agent) paneState(s *v1.Silo, ok bool, reason, msg string) bool {
	base := a.runCtx
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithTimeout(base, paneStatusTimeout)
	defer cancel()
	status := meta.ConditionTrue
	if !ok {
		status = meta.ConditionFalse
	}
	return a.setStatus(ctx, s, func(st *v1.SiloStatus) {
		setCond(st, "Panes", status, reason, msg, s.Generation, a.now())
	}) == nil
}
