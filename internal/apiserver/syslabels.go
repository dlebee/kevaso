package apiserver

import (
	"context"
	"net/http"
	"reflect"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/pki"
)

// systemLabelWriter is who may write kevaso.com/ labels: the admin certificate (kvoadm's, and
// the admin socket's) and Kevaso's own controllers (kevasod, a control-plane host). A person
// signed in with kvo is not, whatever their role, nor is a worker or a service account.
func systemLabelWriter(id pki.Identity) bool {
	switch {
	case id == Component, id == LocalAdmin:
		return true
	case id.Type == "user" && id.Role == "cluster-admin": // the admin certificate (kvoadm)
		return true
	case id.Type == "host" && id.Role == "control-plane":
		return true
	}
	return false
}

// labelsOf is a stored object's labels (nil when there is none: a create).
func labelsOf(obj meta.Object) map[string]string {
	if obj == nil || reflect.ValueOf(obj).IsNil() {
		return nil
	}
	return obj.GetObjectMeta().Labels
}

// holdSystemLabels runs on every write of every kind (create, update, status; built-in and
// defined kinds), on the object as it will be stored, after mutation policies: kevaso.com/ is
// the system's. Anyone but a systemLabelWriter adding or changing a kevaso.com/ label is
// refused; a write that leaves one out keeps it, so a plain kvo apply still works and still
// cannot remove it. On a Host, the labels it derives (hostname, region, zone, provider) are set
// from it, and a write changing one to another value is refused, whoever sends it. stored is the
// object's labels as stored (nil on create).
func (s *Server) holdSystemLabels(ctx context.Context, stored map[string]string, obj meta.Object) error {
	m := obj.GetObjectMeta()
	kind := obj.GetTypeMeta().Kind
	h, isHost := obj.(*v1.Host)
	var derived map[string]string
	if isHost {
		derived = v1.HostSystemLabels(h)
	}
	if hd, ok := obj.(*v1.HostDaemon); ok {
		// A HostDaemon's kevaso.com/ labels are its spec's (provider, side, host), whoever writes
		// it (its host does): set from it, and never another value.
		want := v1.HostDaemonLabels(hd)
		for k, v := range m.Labels {
			if v1.IsSystemLabel(k) && want[k] != v {
				return errf(http.StatusUnprocessableEntity, "Invalid", "%s %s: metadata.labels: %s=%s: a host daemon's kevaso.com/ labels are its provider, side and host", kind, m.Name, k, v)
			}
		}
		if m.Labels == nil {
			m.Labels = map[string]string{}
		}
		for k, v := range want {
			m.Labels[k] = v
		}
		return nil
	}
	id, _ := IdentityFrom(ctx)
	writer := s.auth == nil || systemLabelWriter(id) // no authentication (kevasod dev): no identities to tell apart
	for k, v := range m.Labels {
		if !v1.IsSystemLabel(k) {
			continue
		}
		if isHost && isDerivedKey(k) {
			if want, ok := derived[k]; ok && v != want && v != stored[k] { // as read and sent back (the zone just changed): fine
				return errf(http.StatusUnprocessableEntity, "Invalid", "%s %s: metadata.labels: %s=%s, but the host says %s: %s", kind, m.Name, k, v, want, v1.SystemLabelRefusal(k))
			}
			continue
		}
		if was, had := stored[k]; (!had || was != v) && !writer {
			return errf(http.StatusForbidden, "Forbidden", "%s %s: metadata.labels: %s", kind, m.Name, v1.SystemLabelRefusal(k))
		}
	}
	for k, v := range stored { // left out: kept (only a systemLabelWriter removes one)
		if _, sent := m.Labels[k]; v1.IsSystemLabel(k) && !sent && !writer && (!isHost || !isDerivedKey(k)) {
			if m.Labels == nil {
				m.Labels = map[string]string{}
			}
			m.Labels[k] = v
		}
	}
	if isHost {
		v1.SetHostSystemLabels(h)
	}
	return nil
}

func isDerivedKey(k string) bool {
	switch k {
	case v1.LabelHostname, v1.LabelRegion, v1.LabelZone, v1.LabelProvider:
		return true
	}
	return false
}
