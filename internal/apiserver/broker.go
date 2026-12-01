package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/audit"
	"kevaso.com/core/internal/secrets"
	"kevaso.com/core/internal/store"
)

// The broker's decisions (design §8.2), on the control plane. A host relays what one of its silos
// asked its local endpoint, and the silo's identity is what the host says from where the request
// arrived (its source address on the bridge, ADR 0009), never the silo's own words. The control
// plane then checks:
//   - the host is the silo's host (a host only ever gets secrets for silos placed on it);
//   - the silo's spec gives it that secret, that way, and the secret allows it (the namespace is
//     the boundary: a silo may name any secret of its own).
//
// Anything refused answers like a name that doesn't exist, so a silo can't probe for secrets.
// Every call is audited, allowed or not.

// errNoSecret is the one answer for "doesn't exist", "not yours" and "not that way".
func errNoSecret(name string) error { return fmt.Errorf("no secret %q for this silo", name) }

type brokerCall struct {
	silo *v1.Silo
}

func (s *Server) agentBroker(w http.ResponseWriter, r *http.Request) {
	id, ok := IdentityFrom(r.Context())
	if s.auth == nil { // kevasod dev: no authentication, it's all one process
		id, ok = Component, true
	}
	if !ok || (id.Type != "host" && id != Component) || r.Method != http.MethodPost {
		writeErr(w, errf(http.StatusForbidden, "Forbidden", "only hosts relay broker requests"))
		return
	}
	var req client.AgentBrokerRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, errf(http.StatusBadRequest, "BadRequest", "broker request: %v", err))
		return
	}
	portOp := req.Request.Op == client.OpPortOpen || req.Request.Op == client.OpPortClose // leases need no KMS
	pullOp := req.Request.Op == client.OpPullCredential                                   // only a credential found needs it
	if s.vault == nil && !portOp && !pullOp {
		writeErr(w, errf(http.StatusServiceUnavailable, "Unavailable", "this server has no KMS"))
		return
	}
	host := id.Name
	if id == Component {
		host = req.Host
	}
	ctx := r.Context()
	resp, reason, allowed := s.broker(ctx, host, req)
	if s.auth != nil && s.auth.Audit != nil {
		s.auth.Audit.Record(audit.Entry{
			Time: s.clock.Now(), Event: "broker", User: "system:silo:" + req.Namespace + ":" + req.Name, Type: "silo",
			Verb: req.Request.Op, Resource: map[bool]string{false: "secrets", true: v1.ResourceExposure}[portOp], Namespace: req.Namespace, Name: req.Request.Name,
			Allowed: allowed, Reason: reason + askedKey(req.Request) + " (via host " + host + ")",
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

// askedKey is what the audit adds for a key asked for by name (or every key, "*").
func askedKey(r client.BrokerRequest) string {
	if r.Key == "" {
		return ""
	}
	return " (key " + r.Key + " asked for)"
}

// broker decides and answers one request; the reason is for the audit log only.
func (s *Server) broker(ctx context.Context, host string, req client.AgentBrokerRequest) (client.BrokerResponse, string, bool) {
	call, err := s.brokerSilo(ctx, host, req)
	if err != nil {
		return client.BrokerResponse{Error: "this silo has no access to the broker", Code: client.CodeNotFound}, err.Error(), false
	}
	op := req.Request
	refuse := func(why string) (client.BrokerResponse, string, bool) {
		return client.BrokerResponse{Error: errNoSecret(op.Name).Error(), Code: client.CodeNotFound}, why, false
	}
	switch op.Op {
	case client.OpGetSecret: // what the silo asks for itself: broker deliveries only (the rest are the host's to write)
		if op.Key == "" {
			return refuse("no key named (ask for /v1/secrets/NAME/KEY, or /v1/secrets/NAME/* for every key)")
		}
		sec, e, why := s.siloSecret(ctx, call, op.Name, op.Key, v1.DeliverBroker)
		if sec == nil {
			return refuse(why)
		}
		var keys []string // what the silo asked for, of what its entry gives
		if op.Key == v1.AllKeys {
			keys = e.Keys(sec.Status.Keys)
		} else if e.Gives(op.Key) && contains(sec.Status.Keys, op.Key) {
			keys = []string{op.Key}
		}
		if len(keys) == 0 {
			return refuse("the secret has no such key (or no value yet)")
		}
		approved := ""
		if e.NeedsApproval() {
			ok, resp, why := s.needsYes(ctx, approvalCall(call, op, v1.ApprovalForSecret))
			if !ok {
				return resp, why, false
			}
			approved = ", " + why
		}
		data, ver, err := s.vault.Value(ctx, sec)
		if err != nil {
			return refuse(err.Error())
		}
		out := map[string][]byte{}
		for _, k := range keys {
			if b, ok := data[k]; ok {
				out[k] = b
				delete(data, k)
			}
		}
		secrets.Clear(data)
		if len(out) == 0 {
			return refuse("the secret has no such key now")
		}
		reason := fmt.Sprintf("broker, keys %s%s", strings.Join(keys, ","), approved)
		if op.Key != v1.AllKeys { // one key asked for by name: its bytes
			return client.BrokerResponse{Value: out[op.Key], Version: ver}, reason, true
		}
		return client.BrokerResponse{Data: out, Version: ver}, reason, true
	case client.OpSign, client.OpPublicKey:
		sec, e, why := s.siloSecret(ctx, call, op.Name, "", v1.DeliverSign)
		if sec == nil {
			return refuse(why)
		}
		if op.Op == client.OpPublicKey { // public: never needs a yes
			return client.BrokerResponse{PublicKey: sec.Status.PublicKey, Version: sec.Status.Version}, "sign, public key", true
		}
		approved := ""
		if e.NeedsApproval() {
			ok, resp, why := s.needsYes(ctx, approvalCall(call, op, v1.ApprovalForSign))
			if !ok {
				return resp, why, false
			}
			approved = ", " + why
		}
		sig, err := s.vault.Sign(ctx, sec, secrets.SignRequest{Payload: op.Payload})
		if err != nil {
			return refuse(err.Error())
		}
		return client.BrokerResponse{Signature: sig}, "sign" + approved, true
	case client.OpDeliveries, client.OpDeliveryValues:
		return s.deliveries(ctx, call, op.Op == client.OpDeliveryValues)
	case client.OpInjections:
		return s.injections(ctx, call)
	case client.OpAskInject:
		return s.askInject(ctx, call, op)
	case client.OpPullCredential:
		return s.brokerPull(ctx, call, op)
	case client.OpPane, client.OpPaneBundle:
		return s.brokerPane(ctx, call, op)
	case client.OpPortOpen, client.OpPortClose:
		return s.brokerPort(ctx, call, op)
	}
	return client.BrokerResponse{Error: "unknown op " + op.Op}, "unknown op", false
}

// hostDelivery is one key the host writes into the silo: a variable (env, envFrom) or a file
// (file, once).
type hostDelivery struct {
	secret, key, mode, path, env string
}

// hostDeliveries are what the host writes into the silo, from its spec, by secret: env one key,
// envFrom every key (PREFIX + KEY), file and once a key or every key. Keys come from have (the
// secret's keys now). Pure.
func hostDeliveries(sp *v1.SiloSpec, name string, have []string) []hostDelivery {
	var out []hostDelivery
	for _, e := range sp.Env {
		if r := e.ValueFrom.SecretKeyRef; r != nil && r.Name == name && contains(have, r.Key) {
			out = append(out, hostDelivery{secret: name, key: r.Key, mode: v1.DeliverEnv, env: e.Name})
		}
	}
	for _, e := range sp.EnvFrom {
		if e.SecretRef != nil && e.SecretRef.Name == name {
			for _, k := range have {
				out = append(out, hostDelivery{secret: name, key: k, mode: v1.DeliverEnv, env: v1.EnvFromName(e.Prefix, k)})
			}
		}
	}
	for _, e := range sp.Secrets {
		if mode := e.Delivery(); e.Name == name && (mode == v1.DeliverFile || mode == v1.DeliverOnce) {
			for _, k := range e.Keys(have) {
				out = append(out, hostDelivery{secret: name, key: k, mode: mode, path: e.FilePathOn(sp.Runtime, k)})
			}
		}
	}
	return out
}

// deliveries are the silo's env, file and once keys for its host to write, with their values
// when values is set, and its service account's identity. A secret that doesn't allow the mode
// is left out (the audit says which).
func (s *Server) deliveries(ctx context.Context, call *brokerCall, values bool) (client.BrokerResponse, string, bool) {
	var out []client.Delivery
	var left []string
	fail := func(name string, err error) (client.BrokerResponse, string, bool) {
		for _, d := range out {
			clear(d.Value)
		}
		return client.BrokerResponse{Error: "deliveries: " + name + ": can't be read now; try again"}, err.Error(), false
	}
	sp := &call.silo.Spec
	for _, name := range sp.SecretNames() {
		sec := s.secretNamed(ctx, call.silo.Namespace, name)
		if sec == nil || sec.Status.Version == 0 {
			continue
		}
		ds := hostDeliveries(sp, name, sec.Status.Keys)
		if len(ds) == 0 {
			continue
		}
		var data map[string][]byte
		for _, d := range ds {
			if !sec.Allows(d.mode) {
				left = append(left, name+" (it doesn't allow "+d.mode+")")
				continue
			}
			if values && data == nil {
				v, ver, err := s.vault.Value(ctx, sec)
				if err != nil {
					return fail(name, err)
				}
				if ver != sec.Status.Version { // a write between the two reads: its status is behind
					secrets.Clear(v)
					return fail(name, fmt.Errorf("version %d sealed, status says %d", ver, sec.Status.Version))
				}
				data = v
			}
			cd := client.Delivery{Name: name, Key: d.key, Mode: d.mode, Path: d.path, Env: d.env, Version: sec.Status.Version}
			if data != nil {
				cd.Value = append([]byte(nil), data[d.key]...)
			}
			out = append(out, cd)
		}
		secrets.Clear(data)
	}
	ids, why, err := s.identityDeliveries(ctx, call.silo, values)
	if err != nil {
		return fail("its service account's token", err)
	}
	out = append(out, ids...)
	if why != "" {
		why = "; " + why
	}
	if len(left) > 0 {
		why += "; left out: " + strings.Join(left, ", ")
	}
	if values {
		return client.BrokerResponse{Deliveries: out}, fmt.Sprintf("%d env/file/once deliveries, with values, for the host to write%s", len(out), why), true
	}
	return client.BrokerResponse{Deliveries: out}, fmt.Sprintf("%d env/file/once deliveries%s", len(out), why), true
}

// injections are the headers the egress proxy (proxy) and gate (intercept) add for the silo, by
// host, with their values: each proxy and intercept entry whose secret allows that mode and holds
// the key named.
func (s *Server) injections(ctx context.Context, call *brokerCall) (client.BrokerResponse, string, bool) {
	var out []client.Injection
	var left []string
	for _, e := range call.silo.Spec.Secrets {
		if !e.Injects() || e.To == nil {
			continue
		}
		mode := e.Delivery()
		sec := s.secretNamed(ctx, call.silo.Namespace, e.Name)
		switch {
		case sec == nil:
			left = append(left, e.Name+" (no such secret)")
			continue
		case !sec.Allows(mode):
			left = append(left, e.Name+" (it doesn't allow "+mode+")")
			continue
		case e.Key == "" || !contains(sec.Status.Keys, e.Key):
			left = append(left, e.Name+" (no key "+e.Key+" now)")
			continue
		}
		value, ver, err := s.vault.KeyValue(ctx, sec, e.Key)
		if err != nil {
			left = append(left, e.Name+" ("+err.Error()+")")
			continue
		}
		format := e.To.FormatOrDefault()
		out = append(out, client.Injection{Mode: mode, Host: strings.ToLower(strings.TrimSuffix(e.To.Host, ".")), Header: e.To.HeaderOrDefault(),
			Value: strings.Replace(format, "{{value}}", string(value), 1), Format: format,
			Secret: e.Name, Key: e.Key, Version: ver, Approval: e.NeedsApproval()})
		clear(value)
	}
	why := fmt.Sprintf("%d injections for the egress proxy and gate", len(out))
	if len(left) > 0 {
		why += "; left out: " + strings.Join(left, ", ")
	}
	return client.BrokerResponse{Injections: out}, why, true
}

// askInject answers the egress proxy or gate: may this request to host have the secret added
// (mode proxy or intercept)? An entry that needs no yes answers at once.
func (s *Server) askInject(ctx context.Context, call *brokerCall, req client.BrokerRequest) (client.BrokerResponse, string, bool) {
	host := strings.ToLower(strings.TrimSuffix(req.Host, "."))
	use := map[string]string{v1.DeliverProxy: v1.ApprovalForProxy, v1.DeliverIntercept: v1.ApprovalForIntercept}[req.Mode]
	for _, e := range call.silo.Spec.Secrets {
		if e.Name != req.Name || e.Delivery() != req.Mode || !e.Injects() || e.To == nil || strings.ToLower(strings.TrimSuffix(e.To.Host, ".")) != host {
			continue
		}
		if !e.NeedsApproval() {
			return client.BrokerResponse{}, req.Mode + " needs no approval", true
		}
		ok, resp, why := s.needsYes(ctx, approvalCall(call, req, use))
		return resp, why, ok
	}
	return client.BrokerResponse{Error: errNoSecret(req.Name).Error()}, "no " + req.Mode + " entry adds this secret for " + host, false
}

// brokerSilo finds the silo and checks it's on the asking host.
func (s *Server) brokerSilo(ctx context.Context, host string, req client.AgentBrokerRequest) (*brokerCall, error) {
	o, err := s.store.Get(ctx, store.Key{Kind: "Silo", Namespace: req.Namespace, Name: req.Name})
	if err != nil {
		return nil, fmt.Errorf("silo %s/%s: %w", req.Namespace, req.Name, err)
	}
	obj, _, err := v1.Decode(o.Data)
	if err != nil {
		return nil, err
	}
	silo := obj.(*v1.Silo)
	switch {
	case silo.UID != req.UID:
		return nil, fmt.Errorf("silo %s/%s is another one now (uid %s, asked for %s)", req.Namespace, req.Name, silo.UID, req.UID)
	case host == "" || silo.Status.Host != host:
		return nil, fmt.Errorf("silo %s/%s isn't placed on host %q", req.Namespace, req.Name, host)
	case silo.DeletionTimestamp != nil:
		return nil, fmt.Errorf("silo %s/%s is being deleted", req.Namespace, req.Name)
	}
	return &brokerCall{silo: silo}, nil
}

func (s *Server) secretNamed(ctx context.Context, ns, name string) *v1.Secret {
	o, err := s.store.Get(ctx, store.Key{Kind: "Secret", Namespace: ns, Name: name})
	if err != nil {
		return nil
	}
	obj, _, err := v1.Decode(o.Data)
	if err != nil {
		return nil
	}
	return obj.(*v1.Secret)
}

// siloSecret finds the silo's entry giving it secret name (key, when one is asked for: an entry
// naming another key doesn't) in mode, and checks the secret allows it. An entry that needs no approval wins over one that does: the silo
// has the secret without asking anyway.
func (s *Server) siloSecret(ctx context.Context, call *brokerCall, name, key, mode string) (*v1.Secret, v1.SiloSecret, string) {
	var found []v1.SiloSecret
	for _, e := range call.silo.Spec.Secrets {
		if e.Name == name && e.Delivery() == mode && (key == "" || key == v1.AllKeys || e.Gives(key)) {
			found = append(found, e)
		}
	}
	if len(found) == 0 {
		return nil, v1.SiloSecret{}, "the silo's spec doesn't give it this secret that way"
	}
	sec := s.secretNamed(ctx, call.silo.Namespace, name)
	switch {
	case sec == nil:
		return nil, v1.SiloSecret{}, "the secret doesn't exist"
	case !sec.Allows(mode):
		return nil, v1.SiloSecret{}, "the secret doesn't allow delivery " + mode
	}
	for _, e := range found {
		if !e.NeedsApproval() {
			return sec, e, ""
		}
	}
	return sec, found[0], ""
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// identityDeliveries are the files of a silo's identity for the cluster API, when it runs as a
// service account (v1.ServiceAccountDir): a token bound to the silo, the CA, its namespace and the
// API's address from inside it. Their version turns every v1.ServiceAccountRenew, so the host writes
// a new token well before the one it has (v1.ServiceAccountTTL) runs out. why says why there are
// none (no such account yet: the silo runs without an identity until there is).
func (s *Server) identityDeliveries(ctx context.Context, silo *v1.Silo, values bool) ([]client.Delivery, string, error) {
	sa := silo.Spec.ServiceAccount
	if sa == "" || s.auth == nil || s.auth.Issuer == nil {
		return nil, "", nil
	}
	if _, err := s.store.Get(ctx, store.Key{Kind: "ServiceAccount", Namespace: silo.Namespace, Name: sa}); errors.Is(err, store.ErrNotFound) {
		return nil, "service account " + sa + " doesn't exist yet: no identity delivered", nil
	} else if err != nil {
		return nil, "", err
	}
	version := s.clock.Now().Unix() / int64(v1.ServiceAccountRenew/time.Second)
	files := []struct {
		key   string
		value func() ([]byte, error)
	}{
		{"token", func() ([]byte, error) {
			tok, _, err := s.auth.Issuer.SiloToken(ctx, silo.Namespace, sa, silo.Name, silo.UID, v1.ServiceAccountTTL)
			return []byte(tok), err
		}},
		{"ca.crt", func() ([]byte, error) { return append([]byte(nil), s.auth.CA.PEM...), nil }},
		{"namespace", func() ([]byte, error) { return []byte(silo.Namespace), nil }},
		{"server", func() ([]byte, error) { return []byte(v1.SiloAPIServer()), nil }},
	}
	var out []client.Delivery
	for _, f := range files {
		d := client.Delivery{Name: v1.ServiceAccountDelivery, Key: f.key, Mode: v1.DeliverFile, Path: v1.ServiceAccountDir + "/" + f.key, Version: version}
		if values {
			v, err := f.value()
			if err != nil {
				for _, o := range out {
					clear(o.Value)
				}
				return nil, "", err
			}
			d.Value = v
		}
		out = append(out, d)
	}
	return out, "", nil
}
