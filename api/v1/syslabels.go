package v1

import (
	"fmt"
	"sort"
	"strings"
)

// SystemLabelPrefix marks the labels Kevaso owns. Only the admin certificate (kvoadm) and
// Kevaso's own controllers write them; kvo label refuses them, and on a Host the API refuses
// anyone else's change to one.
const SystemLabelPrefix = "kevaso.com/"

// The labels Kevaso keeps on every Host, from the Host itself: placement.hostSelector can name
// them like any other label (kevaso.com/zone: b).
const (
	LabelHostname = "kevaso.com/hostname" // metadata.name
	LabelRegion   = "kevaso.com/region"   // spec.region
	LabelZone     = "kevaso.com/zone"     // spec.zone
	LabelProvider = "kevaso.com/provider" // status.provider.name
)

// IsSystemLabel reports a label key under kevaso.com/.
func IsSystemLabel(key string) bool { return strings.HasPrefix(key, SystemLabelPrefix) }

// UserLabels is labels without the kevaso.com/ ones (nil for none).
func UserLabels(labels map[string]string) map[string]string {
	var out map[string]string
	for k, v := range labels {
		if IsSystemLabel(k) {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[k] = v
	}
	return out
}

// HostSystemLabels are the kevaso.com/ labels a Host carries, derived from it: its name, its
// region and zone (when set), and its provider (when one manages it). Pure.
func HostSystemLabels(h *Host) map[string]string {
	out := map[string]string{LabelHostname: h.Name}
	if h.Spec.Region != "" {
		out[LabelRegion] = h.Spec.Region
	}
	if h.Spec.Zone != "" {
		out[LabelZone] = h.Spec.Zone
	}
	if h.Status.Provider != nil && h.Status.Provider.Name != "" {
		out[LabelProvider] = h.Status.Provider.Name
	}
	return out
}

// SetHostSystemLabels writes HostSystemLabels into h's labels, removing a derived one whose
// source is gone (a zone cleared). Other kevaso.com/ labels and people's labels stay.
func SetHostSystemLabels(h *Host) {
	want := HostSystemLabels(h)
	if h.Labels == nil {
		h.Labels = map[string]string{}
	}
	for _, k := range []string{LabelHostname, LabelRegion, LabelZone, LabelProvider} {
		if v, ok := want[k]; ok {
			h.Labels[k] = v
		} else {
			delete(h.Labels, k)
		}
	}
}

// SystemLabelChanges are the kevaso.com/ keys whose value differs between old and new labels
// (added, changed or removed), sorted. Pure.
func SystemLabelChanges(old, new map[string]string) []string {
	var keys []string
	seen := map[string]bool{}
	for _, m := range []map[string]string{old, new} {
		for k := range m {
			if !IsSystemLabel(k) || seen[k] {
				continue
			}
			seen[k] = true
			ov, oin := old[k]
			nv, nin := new[k]
			if oin != nin || ov != nv {
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	return keys
}

// HostLabels are the labels placement.hostSelector matches on a Host: its own labels with the
// kevaso.com/ ones derived from it on top (so they hold even before the API has stored them).
// Pure.
func HostLabels(h *Host) map[string]string {
	out := make(map[string]string, len(h.Labels)+4)
	for k, v := range h.Labels {
		out[k] = v
	}
	for k, v := range HostSystemLabels(h) {
		out[k] = v
	}
	return out
}

// SystemLabelRefusal is why a kevaso.com/ label can't be set, changed or removed by hand, and
// where its value comes from. kvo label and the API say the same.
func SystemLabelRefusal(key string) string {
	from := "Kevaso's controllers set it"
	switch key {
	case LabelHostname:
		from = "it is the host's name"
	case LabelRegion:
		from = "it follows the host's region, which kvoadm sets (kvoadm worker install --region)"
	case LabelZone:
		from = "it follows the host's zone, which kvoadm sets (kvoadm worker install --zone)"
	case LabelProvider:
		from = "it is the provider that made the host"
	}
	return fmt.Sprintf("%s is Kevaso's own label: only kvoadm and Kevaso's controllers set kevaso.com/ labels, and %s. Use a key of your own instead (e.g. %s=…)",
		key, from, strings.TrimPrefix(key, SystemLabelPrefix))
}
