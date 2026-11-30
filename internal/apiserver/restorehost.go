package apiserver

import (
	"context"
	"encoding/json"
	"errors"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/controllers/restore"
	"kevaso.com/core/internal/store"
)

// accountedHostDelete records a confirmed-off delete on the gate, so the account stops waiting
// for a host that is gone.
func (s *Server) accountedHostDelete(ctx context.Context, name string, confirmOff bool) {
	if confirmOff {
		s.noteConfirmedOff(ctx, name) // a confirmed-off host is accounted in the restored history
	}
}

func (s *Server) noteConfirmedOff(ctx context.Context, name string) {
	key := store.Key{Kind: "RestoreGate", Name: v1.RestoreGateName}
	for range 5 {
		o, err := s.store.Get(ctx, key)
		if err != nil {
			return
		}
		obj, _, err := v1.Decode(o.Data)
		if err != nil {
			return
		}
		g, ok := obj.(*v1.RestoreGate)
		if !ok || restore.ConfirmedOff(g, name) {
			return
		}
		g.Spec.ConfirmedOff = append(g.Spec.ConfirmedOff, name)
		g.ResourceVersion = ""
		b, err := json.Marshal(g)
		if err != nil {
			return
		}
		if _, err := s.store.Update(ctx, key, b, o.Revision); errors.Is(err, store.ErrConflict) {
			continue
		}
		return
	}
}
