package kvo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
)

// top is `kvo top silos [NAME]` and `kvo top hosts [NAME]`: what they use now, read from their
// hosts (never stored, no history). --watch asks again every few seconds until interrupted.
func top(ctx context.Context, c *client.Client, o opts, stdout io.Writer) error {
	if len(o.args) == 0 || len(o.args) > 2 {
		return errors.New("usage: kvo top silos [NAME] [-n NS | -A] | kvo top hosts [NAME] [-o json|yaml] [--watch]")
	}
	name := ""
	if len(o.args) == 2 {
		name = o.args[1]
	}
	var show func() error
	switch o.args[0] {
	case "silo", "silos", "si":
		show = func() error { return topSilos(ctx, c, o, name, stdout) }
	case "host", "hosts":
		show = func() error { return topHosts(ctx, c, o, name, stdout) }
	default:
		return fmt.Errorf("kvo top %s: want silos or hosts", o.args[0])
	}
	if !o.topWatch {
		return show()
	}
	for {
		if err := show(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(topEvery):
		}
		_, _ = fmt.Fprintln(stdout)
	}
}

// topEvery is how often --watch asks again: a host reads its silos every 15 s, so more often
// would show the same numbers.
const topEvery = 5 * time.Second

func topSilos(ctx context.Context, c *client.Client, o opts, name string, w io.Writer) error {
	var us []v1.SiloUsage
	switch {
	case name != "":
		u, err := c.SiloUsage(ctx, defaultNS(o), name)
		if err != nil {
			return err
		}
		us = []v1.SiloUsage{u}
	case o.all:
		var err error
		if us, err = c.SiloUsages(ctx, ""); err != nil {
			return err
		}
	default:
		var err error
		if us, err = c.SiloUsages(ctx, defaultNS(o)); err != nil {
			return err
		}
	}
	switch o.output {
	case "json", "yaml":
		return printList(w, o.output, us)
	case "", "wide":
	default:
		return fmt.Errorf("unknown output %q: use yaml, json or wide", o.output)
	}
	if len(us) == 0 {
		_, err := fmt.Fprintln(w, "No silos.")
		return err
	}
	writeSiloTop(w, us, o.all)
	return nil
}

// writeSiloTop is the silos table: CPU against the silo's cores, memory against its limit
// (what predicts an out-of-memory kill), "near" above 80%, kills since it started.
func writeSiloTop(w io.Writer, us []v1.SiloUsage, namespaces bool) {
	tw := tabwriter.NewWriter(safeTerminal(w), 0, 0, 2, ' ', 0)
	head := "NAME\tHOST\tCPU\tMEMORY\t\tOOM\t"
	if namespaces {
		head = "NAMESPACE\t" + head
	}
	_, _ = fmt.Fprintln(tw, head)
	for _, u := range us {
		row := ""
		if namespaces {
			row = u.Namespace + "\t"
		}
		row += u.Name + "\t" + dash(u.Host) + "\t"
		if u.Unknown != "" && u.Memory == nil {
			row += "-\t-\t\t-\t(" + u.Unknown + ")"
		} else {
			pct := memPercent(u.Memory, u.MemoryLimit)
			if u.MemoryNote != "" { // not the silo's own use (a tart VM is always about its size): no warning
				pct = ""
			}
			row += cpuOf(u.CPU, u.CPULimit) + "\t" + memOf(u.Memory, u.MemoryLimit) + "\t" + pct + "\t" + oomOf(u.OOMKills) + "\t"
			if u.MemoryNote != "" {
				row += "(memory: " + u.MemoryNote + ")"
			}
		}
		_, _ = fmt.Fprintln(tw, row)
	}
	_ = tw.Flush()
}

func topHosts(ctx context.Context, c *client.Client, o opts, name string, w io.Writer) error {
	var us []v1.HostUsage
	if name != "" {
		u, err := c.HostUsage(ctx, name)
		if err != nil {
			return err
		}
		us = []v1.HostUsage{u}
	} else {
		var err error
		if us, err = c.HostUsages(ctx); err != nil {
			return err
		}
	}
	switch o.output {
	case "json", "yaml":
		return printList(w, o.output, us)
	case "", "wide":
	default:
		return fmt.Errorf("unknown output %q: use yaml, json or wide", o.output)
	}
	writeHostTop(w, us)
	return nil
}

// writeHostTop is the hosts table: the whole machine, then what its silos asked for (what
// scheduling counts, against allocatable) and what they use.
func writeHostTop(w io.Writer, us []v1.HostUsage) {
	tw := tabwriter.NewWriter(safeTerminal(w), 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "HOST\tCPU\tMEMORY\tSILOS\tREQUESTED (CPU, MEM)\tSILOS USE (CPU, MEM)\tALLOCATABLE\t")
	for _, u := range us {
		alloc := "-"
		if u.Allocatable.CPU > 0 || u.Allocatable.Memory != "" {
			alloc = strconv.Itoa(u.Allocatable.CPU) + " / " + dash(u.Allocatable.Memory)
		}
		req, using := "-", "-"
		if u.Silos > 0 {
			req = trimFloat(u.Requested.CPU) + " / " + bytesOf(u.Requested.Memory)
			using = fmt.Sprintf("%.2f / %s", u.SilosUsing.CPU, bytesOf(u.SilosUsing.Memory))
		}
		var cpu, mem string
		if u.Unknown != "" && u.Memory == nil {
			cpu, mem = "-", "-"
		} else {
			cpu, mem = cpuOf(u.CPU, float64(u.CPUCapacity)), memOf(u.Memory, u.MemoryCapacity)
		}
		row := u.Name + "\t" + cpu + "\t" + mem + "\t" + strconv.Itoa(u.Silos) + "\t" + req + "\t" + using + "\t" + alloc + "\t"
		if u.Unknown != "" {
			row += "(" + u.Unknown + ")"
		}
		_, _ = fmt.Fprintln(tw, row)
	}
	_ = tw.Flush()
}

// cpuOf is "0.41 / 4": cores used of the cores it has ("-" for either it doesn't know).
func cpuOf(cpu *float64, of float64) string {
	s := "-"
	if cpu != nil {
		s = fmt.Sprintf("%.2f", *cpu)
	}
	if of > 0 {
		s += " / " + strconv.FormatFloat(of, 'f', -1, 64)
	}
	return s
}

func memOf(mem *int64, of int64) string {
	s := "-"
	if mem != nil {
		s = bytesOf(*mem)
	}
	if of > 0 {
		s += " / " + bytesOf(of)
	}
	return s
}

// memPercent is memory against its limit: "64%", "82% near" above 80%.
func memPercent(mem *int64, of int64) string {
	if mem == nil || of <= 0 {
		return ""
	}
	p := float64(*mem) / float64(of) * 100
	s := fmt.Sprintf("%.0f%%", p)
	if p > 80 {
		s += " near"
	}
	return s
}

func oomOf(n int64) string {
	if n == 0 {
		return "-"
	}
	return strconv.FormatInt(n, 10)
}

// bytesOf is b for people, in binary units: 210Mi, 5.1Gi, 125Gi.
func bytesOf(b int64) string {
	units := []string{"Ki", "Mi", "Gi", "Ti"}
	if b < 1024 {
		return strconv.FormatInt(b, 10)
	}
	v := float64(b)
	u := ""
	for _, n := range units {
		v /= 1024
		u = n
		if v < 1024 {
			break
		}
	}
	if v < 10 && v != float64(int64(v)) {
		return strconv.FormatFloat(v, 'f', 1, 64) + u
	}
	return strconv.FormatFloat(v, 'f', 0, 64) + u
}

func trimFloat(f float64) string {
	return strings.TrimSuffix(strings.TrimRight(fmt.Sprintf("%.2f", f), "0"), ".")
}

// writeSiloUsage is describe's Usage block: what the silo uses now (err: it couldn't be asked,
// which a person without silos/usage gets too; describe still shows the rest).
func writeSiloUsage(w io.Writer, u v1.SiloUsage, err error) {
	tw := tabwriter.NewWriter(safeTerminal(w), 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "Usage:")
	switch {
	case err != nil:
		_, _ = fmt.Fprintf(tw, "  -\t(%v)\n", err)
	case u.Unknown != "" && u.Memory == nil:
		_, _ = fmt.Fprintf(tw, "  -\t(%s)\n", u.Unknown)
	default:
		_, _ = fmt.Fprintf(tw, "  CPU:\t%s\n", cpuOf(u.CPU, u.CPULimit))
		mem := memOf(u.Memory, u.MemoryLimit)
		if p := memPercent(u.Memory, u.MemoryLimit); p != "" && u.MemoryNote == "" {
			mem += "  " + p
		}
		if u.MemoryNote != "" {
			mem += "  (" + u.MemoryNote + ")"
		}
		_, _ = fmt.Fprintf(tw, "  Memory:\t%s\n", mem)
		if u.OOMKills > 0 {
			_, _ = fmt.Fprintf(tw, "  OOM kills:\t%d since it started\n", u.OOMKills)
		}
		if u.SampledAt != nil {
			_, _ = fmt.Fprintf(tw, "  Read:\t%s ago%s\n", since(*u.SampledAt), over(u.Window))
		}
	}
	_ = tw.Flush()
}

// writeHostUsage is describe's Usage block for a host.
func writeHostUsage(w io.Writer, u v1.HostUsage, err error) {
	tw := tabwriter.NewWriter(safeTerminal(w), 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "Usage:")
	switch {
	case err != nil:
		_, _ = fmt.Fprintf(tw, "  -\t(%v)\n", err)
	case u.Unknown != "" && u.Memory == nil:
		_, _ = fmt.Fprintf(tw, "  -\t(%s)\n", u.Unknown)
	default:
		_, _ = fmt.Fprintf(tw, "  CPU:\t%s\n", cpuOf(u.CPU, float64(u.CPUCapacity)))
		_, _ = fmt.Fprintf(tw, "  Memory:\t%s\n", memOf(u.Memory, u.MemoryCapacity))
		_, _ = fmt.Fprintf(tw, "  Silos:\t%d, requested %s CPU / %s, using %.2f CPU / %s\n", u.Silos,
			trimFloat(u.Requested.CPU), bytesOf(u.Requested.Memory), u.SilosUsing.CPU, bytesOf(u.SilosUsing.Memory))
		if u.SampledAt != nil {
			_, _ = fmt.Fprintf(tw, "  Read:\t%s ago%s\n", since(*u.SampledAt), over(u.Window))
		}
	}
	_ = tw.Flush()
}

func over(window string) string {
	if window == "" {
		return ""
	}
	return ", over " + window
}
