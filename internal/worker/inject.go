package worker

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/gate"
)

// The values the egress proxy (deliver: proxy) and gate (deliver: intercept) add to a silo's
// requests, fetched from the control plane for silos on this host and kept a minute; and, for one
// that needs a person's yes, the asking (design §8.7).

type cachedInjections struct {
	uid    string
	at     time.Time                              // when the control plane gave them
	byMode map[string]map[string][]gate.Injection // mode → host → headers
	said   bool                                   // the log has said they are added without the control plane
}

// InjectWithoutContact is how long a host that can't reach its control plane keeps adding a
// secret it was given (K-076). After it, every request is refused until the control plane
// answers again.
const InjectWithoutContact = time.Hour

// cutOff says whether err means the control plane didn't answer (the host is cut off from it),
// rather than answered with a refusal.
func cutOff(err error) bool {
	var ae *client.Error
	if errors.As(err, &ae) {
		return ae.Code >= 500
	}
	return true
}

// upstreamRoots is the system roots plus extraCA (a PEM file: a company proxy's CA, or a test's
// "internet"), or nil for the system roots alone: what the proxy and gate verify hosts with.
func upstreamRoots(extraCA string) (*x509.CertPool, error) {
	if extraCA == "" {
		return nil, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	b, err := os.ReadFile(extraCA)
	if err != nil {
		return nil, err
	}
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s: no certificate", extraCA)
	}
	return pool, nil
}

// invalidate drops cached injections (a secret rotated or a silo changed): the next request gets
// the new value, and no silo ever held the old one.
func (e *egress) invalidate() {
	if e.held != nil && e.held() {
		return // an older control plane's change: what was given before the hold stays (K-097)
	}
	e.mu.Lock()
	e.injected = nil
	e.mu.Unlock()
}

func (e *egress) localSilo(key string) *v1.Silo {
	for _, s := range e.silos() {
		if s.Namespace+"/"+s.Name == key && s.Status.Host == e.hostName {
			return s
		}
	}
	return nil
}

// injections are the headers to add for silo key's requests in mode (proxy or intercept), by host.
func (e *egress) injections(ctx context.Context, key, mode string) (map[string][]gate.Injection, error) {
	silo := e.localSilo(key)
	if silo == nil {
		return nil, fmt.Errorf("%s isn't on this host", key)
	}
	now := time.Now
	if e.now != nil {
		now = e.now
	}
	e.mu.Lock()
	c, cached := e.injected[key]
	cached = cached && c.uid == silo.UID
	if cached && now().Sub(c.at) < time.Minute {
		e.mu.Unlock()
		return c.byMode[mode], nil
	}
	e.mu.Unlock()
	if e.held != nil && e.held() {
		// Held (K-097): an older control plane's answer is never used; what this host was given
		// before the hold is, as for a host cut off (K-076), for at most InjectWithoutContact.
		if !cached {
			return nil, fmt.Errorf("this host is held (its control plane is older than what it saw): no secret it wasn't given before the hold is added until that ends")
		}
		if age := now().Sub(c.at); age >= InjectWithoutContact {
			return nil, fmt.Errorf("this host is held (its control plane is older than what it saw) and was given this secret %s ago: a secret is added for at most %s without a control plane it trusts", age.Round(time.Second), InjectWithoutContact)
		}
		return c.byMode[mode], nil
	}
	var resp client.BrokerResponse
	err := e.c.Call(ctx, http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{
		Namespace: silo.Namespace, Name: silo.Name, UID: silo.UID, Host: e.hostName,
		Request: client.BrokerRequest{Op: client.OpInjections}}, &resp)
	if err != nil && cutOff(err) && cached {
		// Cut off (K-076): what the control plane last gave, until InjectWithoutContact.
		if age := now().Sub(c.at); age >= InjectWithoutContact {
			return nil, fmt.Errorf("the control plane hasn't answered for %s (%v): a secret is added for at most %s without it, and again once it answers", age.Round(time.Second), err, InjectWithoutContact)
		}
		e.mu.Lock()
		if cur, ok := e.injected[key]; ok && cur.at.Equal(c.at) && !cur.said {
			cur.said = true
			e.injected[key] = cur
			e.log("egress gate: %s: the control plane can't be reached (%v): adding what it gave %s ago, for at most %s", key, err, now().Sub(c.at).Round(time.Second), InjectWithoutContact)
		}
		e.mu.Unlock()
		return c.byMode[mode], nil
	}
	if err != nil || resp.Error != "" { // refused: what was given before doesn't cover it
		e.mu.Lock()
		delete(e.injected, key)
		e.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%s", resp.Error)
	}
	byMode := ByMode(resp.Injections)
	e.mu.Lock()
	if e.injected == nil {
		e.injected = map[string]cachedInjections{}
	}
	e.injected[key] = cachedInjections{uid: silo.UID, at: now(), byMode: byMode}
	e.mu.Unlock()
	return byMode[mode], nil
}

// ByMode sorts injections by mode and host; a later header of the same name for one host
// replaces the earlier one, and every other header is kept. Pure.
func ByMode(ins []client.Injection) map[string]map[string][]gate.Injection {
	out := map[string]map[string][]gate.Injection{}
	for _, in := range ins {
		if out[in.Mode] == nil {
			out[in.Mode] = map[string][]gate.Injection{}
		}
		g := gate.Injection{Header: in.Header, Value: in.Value, Approval: in.Approval, Secret: in.Secret}
		slot := out[in.Mode][in.Host]
		replaced := false
		for i := range slot {
			if slot[i].Header == in.Header {
				slot[i], replaced = g, true
				break
			}
		}
		if !replaced {
			slot = append(slot, g)
		}
		out[in.Mode][in.Host] = slot
	}
	return out
}

// askEvery is how often a request waiting for a person's yes asks again.
var askEvery = 2 * time.Second

// ask waits until a request may have a secret that needs a person's yes (design §8.7): it asks
// the control plane, then keeps asking with the pending approval's name until it's answered,
// expires, or the silo gives up on the request.
func (e *egress) ask(ctx context.Context, key, mode, secret, host, method, path string) error {
	silo := e.localSilo(key)
	if silo == nil {
		return fmt.Errorf("%s isn't on this host", key)
	}
	if e.held != nil && e.held() { // K-097: no yes is taken from a control plane this host doesn't trust
		return fmt.Errorf("this host is held (its control plane is older than what it saw): no approval can be asked until that ends")
	}
	req := client.BrokerRequest{Op: client.OpAskInject, Name: secret, Host: host, Method: method, Path: path, Mode: mode}
	told := ""
	for {
		var resp client.BrokerResponse
		err := e.c.Call(ctx, http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{
			Namespace: silo.Namespace, Name: silo.Name, UID: silo.UID, Host: e.hostName, Request: req}, &resp)
		switch {
		case err != nil:
			return err
		case resp.Error != "":
			return fmt.Errorf("%s", resp.Error)
		case resp.Pending == nil:
			return nil
		}
		if told != resp.Pending.Name {
			e.log("egress %s: %s %s https://%s%s waits for approval %s/%s", mode, key, method, host, path, resp.Pending.Namespace, resp.Pending.Name)
			told = resp.Pending.Name
		}
		req.Approval = resp.Pending.Name
		select {
		case <-ctx.Done():
			return fmt.Errorf("stopped waiting for approval %s: %w", resp.Pending.Name, ctx.Err())
		case <-time.After(askEvery):
		}
	}
}
