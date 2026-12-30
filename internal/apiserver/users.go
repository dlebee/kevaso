package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/rbac"
)

// can asks RBAC about a non-resource action (the admin socket may do anything; hosts nothing).
func (s *Server) can(ctx context.Context, id pki.Identity, groups []string, a rbac.Attributes) (rbac.Decision, error) {
	if id == LocalAdmin {
		return rbac.Decision{Allowed: true, Reason: "local admin socket"}, nil
	}
	if id.Type == "host" {
		return rbac.Decision{Reason: "hosts may not manage users"}, nil
	}
	p, err := s.policy.Policy(ctx)
	if err != nil {
		return rbac.Decision{}, err
	}
	if id.Type == "serviceaccount" && (a.Resource == "invites" || a.Resource == "jointokens") {
		// Who may sign in, and what may join as a host, are people's to give, however a role reads.
		return rbac.Decision{Reason: "a service account may not create invites or join tokens"}, nil
	}
	if a.Resource == "invites" && !p.ClusterAdmin(id.Name, groups) {
		// K-058: an invite names the user and the groups it signs in with (cluster-admins among
		// them, or an existing user's name): a cluster-admin's to give by definition.
		return rbac.Decision{Reason: "only a cluster-admin may create invites (an invite names any user and any groups, kevaso:cluster-admins among them): " +
			"ask a cluster-admin to run kvo users invite NAME (or kvoadm users invite NAME)"}, nil
	}
	a.User, a.Groups = id.Name, groups
	return p.Authorize(a), nil
}

// users serves /admin/invites, GET /admin/users, POST /admin/users/NAME/disable and DELETE
// /admin/users/NAME. RBAC: create invites, list users, update users, delete users (cluster-admin
// has them all). An invite with replace also needs update on that user: it ends their sessions.
func (s *Server) users(w http.ResponseWriter, r *http.Request, id pki.Identity, groups []string) {
	iss := s.auth.Issuer
	if iss == nil && r.URL.Path != "/admin/join-tokens" {
		writeErr(w, errf(http.StatusNotFound, "NotFound", "this cluster has no issuer"))
		return
	}
	var a rbac.Attributes
	var name string
	switch {
	case r.URL.Path == "/admin/invites" && r.Method == http.MethodPost:
		a = rbac.Attributes{Verb: "create", Resource: "invites"}
	case r.URL.Path == "/admin/join-tokens" && r.Method == http.MethodPost:
		a = rbac.Attributes{Verb: "create", Resource: "jointokens"}
	case r.URL.Path == "/admin/users" && r.Method == http.MethodGet:
		a = rbac.Attributes{Verb: "list", Resource: "users"}
	case strings.HasSuffix(r.URL.Path, "/disable") && r.Method == http.MethodPost:
		name = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/admin/users/"), "/disable")
		a = rbac.Attributes{Verb: "update", Resource: "users", Name: name}
	case strings.HasPrefix(r.URL.Path, "/admin/users/") && r.Method == http.MethodDelete:
		name = strings.TrimPrefix(r.URL.Path, "/admin/users/")
		if name == "" || strings.Contains(name, "/") {
			writeErr(w, errf(http.StatusNotFound, "NotFound", "%s %s", r.Method, r.URL.Path))
			return
		}
		a = rbac.Attributes{Verb: "delete", Resource: "users", Name: name}
	default:
		writeErr(w, errf(http.StatusNotFound, "NotFound", "%s %s", r.Method, r.URL.Path))
		return
	}
	d, err := s.can(r.Context(), id, groups, a)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.record(r, id, groups, a, d.Allowed, d.Reason)
	if !d.Allowed {
		writeErr(w, errf(http.StatusForbidden, "Forbidden", "%s: %s", id, d.Reason))
		return
	}
	switch a.Resource + "/" + a.Verb {
	case "jointokens/create":
		body, err := readBody(r)
		if err != nil {
			writeErr(w, err)
			return
		}
		var req client.JoinTokenRequest
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, errf(http.StatusBadRequest, "BadRequest", "%s", err))
			return
		}
		for _, role := range req.Roles {
			if role != "worker" && role != RoleSystemNode {
				writeErr(w, errf(http.StatusBadRequest, "BadRequest", "hosts join as worker or %s", RoleSystemNode))
				return
			}
		}
		ttl := 30 * time.Minute
		if req.TTL != "" {
			if ttl, err = time.ParseDuration(req.TTL); err != nil || ttl <= 0 || ttl > 24*time.Hour {
				writeErr(w, errf(http.StatusBadRequest, "BadRequest", "ttl must be a duration up to 24h"))
				return
			}
		}
		tok, err := s.auth.Tokens.Create(r.Context(), req.Host, req.Roles, ttl)
		if err != nil {
			writeErr(w, errf(http.StatusBadRequest, "BadRequest", "%s", err))
			return
		}
		writeJSON(w, http.StatusOK, client.JoinTokenResponse{Token: tok, Expires: s.clock.Now().Add(ttl)})
	case "invites/create":
		body, err := readBody(r)
		if err != nil {
			writeErr(w, err)
			return
		}
		var req client.InviteRequest
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, errf(http.StatusBadRequest, "BadRequest", "%s", err))
			return
		}
		var ttl time.Duration
		if req.TTL != "" {
			if ttl, err = time.ParseDuration(req.TTL); err != nil || ttl <= 0 || ttl > 7*24*time.Hour {
				writeErr(w, errf(http.StatusBadRequest, "BadRequest", "ttl must be a duration up to 168h"))
				return
			}
		}
		if req.Replace {
			ua := rbac.Attributes{Verb: "update", Resource: "users", Name: req.User}
			d, err := s.can(r.Context(), id, groups, ua)
			if err != nil {
				writeErr(w, err)
				return
			}
			s.record(r, id, groups, ua, d.Allowed, d.Reason)
			if !d.Allowed {
				writeErr(w, errf(http.StatusForbidden, "Forbidden", "%s: %s", id, d.Reason))
				return
			}
			if err := iss.EndSignIns(r.Context(), req.User); err != nil {
				writeErr(w, err)
				return
			}
		}
		code, exp, err := iss.Invite(r.Context(), req.User, req.Groups, ttl)
		if err != nil {
			writeErr(w, errf(http.StatusBadRequest, "BadRequest", "%s", err))
			return
		}
		fp, _ := client.Fingerprint(s.auth.CA.PEM)
		writeJSON(w, http.StatusOK, client.InviteResponse{User: req.User, Code: code, Expires: exp, CAFingerprint: fp})
	case "users/list":
		us, err := iss.Users(r.Context())
		if err != nil {
			writeErr(w, err)
			return
		}
		out := make([]client.User, 0, len(us))
		for _, u := range us {
			out = append(out, client.User(u))
		}
		writeJSON(w, http.StatusOK, map[string][]client.User{"items": out})
	case "users/update":
		if err := iss.Disable(r.Context(), name); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"user": name, "status": "disabled"})
	case "users/delete":
		if err := iss.Delete(r.Context(), name); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"user": name, "status": "deleted"})
	}
}

// canI answers whether the caller may do something: GET /auth/can-i?verb=&resource=&namespace=&name=
func (s *Server) canI(w http.ResponseWriter, r *http.Request, id pki.Identity, groups []string) {
	q := r.URL.Query()
	a := rbac.Attributes{Verb: q.Get("verb"), Resource: q.Get("resource"), Namespace: q.Get("namespace"), Name: q.Get("name")}
	if a.Verb == "" || a.Resource == "" {
		writeErr(w, errf(http.StatusBadRequest, "BadRequest", "verb and resource are required"))
		return
	}
	var d rbac.Decision
	var err error
	if id.Type == "host" {
		d = rbac.Decision{Reason: "hosts aren't governed by RBAC"}
	} else {
		d, err = s.can(r.Context(), id, groups, a)
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, client.CanIResponse{Allowed: d.Allowed, Reason: d.Reason})
}

// serviceAccountToken issues a token for a service account (RBAC: create serviceaccounts/token).
func (s *Server) serviceAccountToken(w http.ResponseWriter, r *http.Request, t target) {
	if r.Method != http.MethodPost {
		writeErr(w, errf(http.StatusMethodNotAllowed, "MethodNotAllowed", "POST to get a token"))
		return
	}
	if s.auth == nil || s.auth.Issuer == nil {
		writeErr(w, errf(http.StatusNotFound, "NotFound", "this cluster has no issuer"))
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var req client.TokenRequest
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, errf(http.StatusBadRequest, "BadRequest", "%s", err))
			return
		}
	}
	d := time.Hour
	if req.Duration != "" {
		if d, err = time.ParseDuration(req.Duration); err != nil || d <= 0 || d > 90*24*time.Hour {
			writeErr(w, errf(http.StatusBadRequest, "BadRequest", "duration must be up to 2160h (90 days)"))
			return
		}
	}
	tok, exp, err := s.auth.Issuer.ServiceAccountToken(r.Context(), t.namespace, t.name, d)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, client.TokenResponse{Token: tok, Expires: exp})
}
