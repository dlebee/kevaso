package kvo

import (
	"bytes"
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

func f64(v float64) *float64 { return &v }
func i64(v int64) *int64     { return &v }

func TestTopSilosTable(t *testing.T) {
	var b bytes.Buffer
	writeSiloTop(&b, []v1.SiloUsage{
		{ObjectMeta: meta.ObjectMeta{Name: "dev"}, Host: "w2", Runtime: "cloud-hypervisor", CPU: f64(0.41), CPULimit: 4, Memory: i64(5 << 30), MemoryLimit: 8 << 30},
		{ObjectMeta: meta.ObjectMeta{Name: "app"}, Host: "w2", Runtime: "docker", CPU: f64(0.02), CPULimit: 1, Memory: i64(210 << 20), MemoryLimit: 256 << 20, OOMKills: 3},
		{ObjectMeta: meta.ObjectMeta{Name: "mac"}, Host: "m1", Runtime: "tart", CPU: f64(1.5), CPULimit: 2, Memory: i64(4117 << 20), MemoryLimit: 4 << 30, MemoryNote: "the VM's footprint on the Mac"},
		{ObjectMeta: meta.ObjectMeta{Name: "probe"}, Host: "w1", Runtime: "docker", Unknown: "host w1 isn't connected"},
	}, false)
	out := b.String()
	for _, want := range []string{
		"NAME   HOST  CPU",
		"dev    w2    0.41 / 4  5Gi / 8Gi",
		"62%",
		"app    w2    0.02 / 1  210Mi / 256Mi",
		"82% near  3",
		"(memory: the VM's footprint on the Mac)",
		"4.0Gi / 4Gi              -",
		"probe  w1    -         -",
		"(host w1 isn't connected)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestTopHostsTable(t *testing.T) {
	var b bytes.Buffer
	writeHostTop(&b, []v1.HostUsage{
		{ObjectMeta: meta.ObjectMeta{Name: "w1"}, CPU: f64(1.9), CPUCapacity: 32, Memory: i64(22 << 30), MemoryCapacity: 125 << 30,
			Allocatable: v1.HostResources{CPU: 30, Memory: "118Gi"}, Requested: v1.UsageQuantities{CPU: 9, Memory: 40 << 30},
			SilosUsing: v1.UsageQuantities{CPU: 1.2, Memory: 18 << 30}, Silos: 5},
		{ObjectMeta: meta.ObjectMeta{Name: "cp1"}, Unknown: "host cp1 isn't connected"},
	})
	out := b.String()
	for _, want := range []string{"w1    1.90 / 32  22Gi / 125Gi  5      9 / 40Gi", "1.20 / 18Gi", "30 / 118Gi", "cp1   -          -", "(host cp1 isn't connected)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestBytesOf(t *testing.T) {
	for in, want := range map[int64]string{512: "512", 210 << 20: "210Mi", 5<<30 + 100<<20: "5.1Gi", 125 << 30: "125Gi", 2 << 40: "2Ti"} {
		if got := bytesOf(in); got != want {
			t.Errorf("%d: %s, want %s", in, got, want)
		}
	}
}
