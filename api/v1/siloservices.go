package v1

import (
	"maps"

	"kevaso.com/core/api/meta"
)

// LabelSilo is on the Services made for a silo's services (spec.services): the silo's name.
const LabelSilo = "kevaso.com/silo"

// OfSilo says whether the Service is one Kevaso made for a silo's service (spec.silo set), rather
// than a standalone Service.
func (s *Service) OfSilo() bool { return s.Spec.Silo != "" }

// Standalone are the standalone Services of svcs: without the ones made for silos' services, which
// nothing routes by (routing comes from the silos themselves).
func Standalone(svcs []*Service) []*Service {
	out := make([]*Service, 0, len(svcs))
	for _, s := range svcs {
		if !s.OfSilo() {
			out = append(out, s)
		}
	}
	return out
}

// SiloServiceObjects are the Services silo s's services show as: one per entry of spec.services,
// named as the service (its name, or the silo's), in the silo's namespace, owned by the silo and
// labelled with it. Each port is named after the declared port it opens, with its number on the
// host or balancer (as), or the declared number on Internal. Pure.
func SiloServiceObjects(s *Silo) []*Service {
	ref := meta.OwnerReference{APIVersion: APIVersion, Kind: "Silo", Name: s.Name, UID: s.UID, Controller: true}
	var out []*Service
	for _, sv := range s.Spec.Services {
		spec := ServiceSpec{Silo: s.Name, Type: sv.TypeOrDefault(), RouteWhen: sv.RouteWhen}
		if spec.Type == ServiceHostPort {
			way := sv.Way()
			spec.HostPort = &way
		}
		if sv.LoadBalancer != nil {
			lb := *sv.LoadBalancer
			spec.LoadBalancer = &lb
		}
		for _, p := range sv.Ports {
			d, ok := s.Spec.Declared(p.Port)
			if !ok {
				continue // admission refuses a service port no declared port has
			}
			port := d.Port
			if spec.Type != ServiceInternal && p.As != 0 {
				port = p.As
			}
			sp := ServicePortSpec{Name: p.Port, Port: port, TargetPort: p.Port}
			if d.Proto() == "UDP" {
				sp.Protocol = "UDP"
			}
			spec.Ports = append(spec.Ports, sp)
		}
		var ann map[string]string
		if len(sv.Annotations) > 0 {
			ann = maps.Clone(sv.Annotations)
		}
		out = append(out, &Service{
			TypeMeta: meta.TypeMeta{APIVersion: APIVersion, Kind: "Service"},
			ObjectMeta: meta.ObjectMeta{Name: ServiceNameOf(sv, s.Name), Namespace: s.Namespace,
				Labels: map[string]string{LabelSilo: s.Name}, Annotations: ann, OwnerReferences: []meta.OwnerReference{ref}},
			Spec: spec,
		})
	}
	return out
}
