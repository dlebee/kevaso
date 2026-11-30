package v1

import (
	"fmt"
	"strconv"
	"strings"
)

var suffixes = []struct {
	s string
	n int64
}{
	{"Ki", 1 << 10}, {"Mi", 1 << 20}, {"Gi", 1 << 30}, {"Ti", 1 << 40},
	{"K", 1e3}, {"M", 1e6}, {"G", 1e9}, {"T", 1e12},
}

// ParseBytes reads a size like 512Mi, 4Gi, 10G or 1048576. Empty is 0.
func ParseBytes(q string) (int64, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return 0, nil
	}
	mult := int64(1)
	for _, s := range suffixes {
		if strings.HasSuffix(q, s.s) {
			q, mult = strings.TrimSuffix(q, s.s), s.n
			break
		}
	}
	n, err := strconv.ParseInt(q, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("size %q: want a whole number with an optional Ki/Mi/Gi/Ti (or K/M/G/T) suffix", q)
	}
	if mult > 1 && n > (1<<62)/mult {
		return 0, fmt.Errorf("size %q is too large", q)
	}
	return n * mult, nil
}

// ParseCPU reads an amount of CPU as Kubernetes writes it, in thousandths of a CPU: 500m is 500,
// 1 is 1000, 2.5 is 2500, 0.1 is 100. Empty is 0. At most three decimals (a thousandth is the
// smallest amount), never negative.
func ParseCPU(q string) (int64, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return 0, nil
	}
	bad := fmt.Errorf("cpu %q: want CPUs as Kubernetes writes them: 500m, 1, 2.5 (at most three decimals)", q)
	if m, ok := strings.CutSuffix(q, "m"); ok {
		n, err := strconv.ParseInt(m, 10, 64)
		if err != nil || n < 0 || n > 1<<40 {
			return 0, bad
		}
		return n, nil
	}
	whole, frac, dot := strings.Cut(q, ".")
	if whole == "" && !dot || len(frac) > 3 || dot && frac == "" {
		return 0, bad
	}
	if whole == "" {
		whole = "0"
	}
	w, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || w < 0 || w > 1<<30 {
		return 0, bad
	}
	f := int64(0)
	if frac != "" {
		if f, err = strconv.ParseInt(frac+strings.Repeat("0", 3-len(frac)), 10, 64); err != nil || f < 0 {
			return 0, bad
		}
	}
	return w*1000 + f, nil
}

// FormatCPU writes thousandths of a CPU as Kubernetes does: whole CPUs as a number (2), the rest
// in m (500m, 2500m).
func FormatCPU(milli int64) string {
	if milli%1000 == 0 {
		return strconv.FormatInt(milli/1000, 10)
	}
	return strconv.FormatInt(milli, 10) + "m"
}

// FormatBytes writes a size with the largest binary suffix that divides it (4Gi, 512Mi, 1536Ki),
// or in bytes.
func FormatBytes(n int64) string {
	for _, s := range []struct {
		s string
		n int64
	}{{"Ti", 1 << 40}, {"Gi", 1 << 30}, {"Mi", 1 << 20}, {"Ki", 1 << 10}} {
		if n != 0 && n%s.n == 0 {
			return strconv.FormatInt(n/s.n, 10) + s.s
		}
	}
	return strconv.FormatInt(n, 10)
}
