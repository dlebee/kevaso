package v1

import "slices"

// ResetsKept is how many spec.reset values a silo remembers as applied (status.image.reset and
// status.image.resets together): putting spec.reset back to one of them resets nothing.
const ResetsKept = 8

// AppliedResets are the spec.reset values this image record says were applied, oldest first.
func (img *SiloImage) AppliedResets() []string {
	if img == nil {
		return nil
	}
	out := slices.Clone(img.Resets)
	if img.Reset != "" && !slices.Contains(out, img.Reset) {
		out = append(out, img.Reset)
	}
	return out
}

// ResetRequested says whether spec.reset is a new reset request for a silo with this image
// record: not "", and none of the values it already had applied. kvo reset sets a fresh time, so
// it always is; an old value put back (a manifest applied again, a take-back after the reset
// ran) is not. Pure.
func (img *SiloImage) ResetRequested(reset string) bool {
	return reset != "" && !slices.Contains(img.AppliedResets(), reset)
}

// RecordReset notes reset as applied: it becomes Reset, the values before it Resets, the oldest
// dropped past ResetsKept. "" changes nothing. Pure (on img).
func (img *SiloImage) RecordReset(reset string) {
	if reset == "" {
		return
	}
	all := slices.DeleteFunc(img.AppliedResets(), func(v string) bool { return v == reset })
	all = append(all, reset)
	if len(all) > ResetsKept {
		all = all[len(all)-ResetsKept:]
	}
	img.Reset, img.Resets = reset, slices.Clone(all[:len(all)-1])
	if len(img.Resets) == 0 {
		img.Resets = nil
	}
}
