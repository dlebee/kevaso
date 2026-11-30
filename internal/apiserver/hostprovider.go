package apiserver

import (
	"encoding/json"
	"net/http"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/store"
)

// HostProviderWrite is PUT …/hosts/NAME/provider: a provider's controller saying the Host is one
// of its machines (ADR 0013), or no longer (null). RBAC: update on hosts/provider. It is the only
// way status.provider changes (a worker's status write keeps it as stored), so what balancers and
// volumes act on is what the provider said. The kevaso.com/provider label follows it.
type HostProviderWrite struct {
	Provider *v1.HostProvider `json:"provider"`
}

func (s *Server) hostProvider(w http.ResponseWriter, r *http.Request, t target) {
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", http.MethodPut)
		writeErr(w, errf(http.StatusMethodNotAllowed, "MethodNotAllowed", "PUT {\"provider\": {name, id, region, privateAddress}} or {\"provider\": null}"))
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var in HostProviderWrite
	if err := json.Unmarshal(body, &in); err != nil {
		writeErr(w, errf(http.StatusBadRequest, "BadRequest", "%s", err))
		return
	}
	if p := in.Provider; p != nil && (p.Name == "" || p.ID == "" || !hostAssignNS.MatchString(p.Name)) {
		writeErr(w, errf(http.StatusUnprocessableEntity, "Invalid", "provider: name (a provider's name: lower-case letters, digits and -) and id are required"))
		return
	}
	ctx := r.Context()
	for attempt := 0; ; attempt++ {
		cur, err := s.store.Get(ctx, store.Key{Kind: "Host", Name: t.name})
		if err != nil {
			writeErr(w, err)
			return
		}
		obj, _, err := v1.Decode(cur.Data)
		if err != nil {
			writeErr(w, err)
			return
		}
		h := obj.(*v1.Host)
		if old := h.Status.Provider; old != nil && in.Provider != nil && old.Name != in.Provider.Name {
			writeErr(w, errf(http.StatusConflict, "Conflict", "host %s is provider %s's machine: %s can't claim it (that provider clears it first, with provider: null)", t.name, old.Name, in.Provider.Name))
			return
		}
		h.Status.Provider = in.Provider
		v1.SetHostSystemLabels(h)
		data, err := json.Marshal(h)
		if err != nil {
			writeErr(w, err)
			return
		}
		o, err := s.store.Update(ctx, cur.Key, data, cur.Revision)
		if err == store.ErrConflict && attempt < 5 {
			continue
		}
		if err != nil {
			writeErr(w, err)
			return
		}
		b, err := render(o)
		if err != nil {
			writeErr(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
		return
	}
}
