package kvoadm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
)

const labelUsage = "kvoadm host label HOST [KEY=VALUE …] [KEY- …] [--cluster NAME]   set a worker's labels (KEY- removes one; with none, lists them): silos choose workers by them (placement.hostSelector)"

// ParseHostLabels reads kvoadm host label's KEY=VALUE (set) and KEY- (remove) arguments.
func ParseHostLabels(args []string) (set map[string]string, remove []string, err error) {
	set = map[string]string{}
	for _, a := range args {
		k, v, isSet := strings.Cut(a, "=")
		switch {
		case isSet:
			set[k] = v
		case strings.HasSuffix(a, "-") && len(a) > 1:
			remove = append(remove, strings.TrimSuffix(a, "-"))
		default:
			return nil, nil, fmt.Errorf("%q: want KEY=VALUE to set a label, or KEY- to remove one\n%s", a, labelUsage)
		}
	}
	for _, k := range remove {
		if _, both := set[k]; both {
			return nil, nil, fmt.Errorf("label %s is both set and removed: say one", k)
		}
	}
	if errs := v1.HostLabelProblems("label", set); len(errs) > 0 {
		return nil, nil, errors.New(strings.Join(errs, "; "))
	}
	return set, remove, nil
}

// hostLabel is kvoadm host label HOST [KEY=VALUE …] [KEY- …] [--cluster NAME].
func hostLabel(ctx context.Context, args []string, out io.Writer) error {
	kctx := ""
	var rest []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--cluster" {
			if i+1 >= len(args) {
				return errors.New("--cluster needs a value")
			}
			kctx = args[i+1]
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	if len(rest) == 0 {
		return errors.New(labelUsage)
	}
	set, remove, err := ParseHostLabels(rest[1:])
	if err != nil {
		return err
	}
	c, _, err := adminClient(ctx, kctx)
	if err != nil {
		return err
	}
	return EditHostLabels(ctx, c, rest[0], set, remove, out)
}

// EditHostLabels sets and removes labels on the worker name of the cluster c, and prints what it
// has then. With nothing to change it only prints them.
func EditHostLabels(ctx context.Context, c *client.Client, name string, set map[string]string, remove []string, out io.Writer) error {
	say := func(f string, a ...any) { _, _ = fmt.Fprintf(out, "→ "+f+"\n", a...) }
	var h v1.Host
	for attempt := 0; ; attempt++ {
		h = v1.Host{}
		if err := c.Get(ctx, "Host", "", name, &h); err != nil {
			return err
		}
		w := h.Spec.Components.Worker
		if w == nil {
			return fmt.Errorf("%s isn't a worker: labels choose where silos run, and only workers run them (kvoadm host enable-worker makes it one)", name)
		}
		if len(set) == 0 && len(remove) == 0 {
			break
		}
		if w.Labels == nil {
			w.Labels = map[string]string{}
		}
		for k, v := range set {
			w.Labels[k] = v
		}
		for _, k := range remove {
			delete(w.Labels, k)
		}
		err := c.Update(ctx, &h)
		if err == nil {
			break
		}
		if !client.IsConflict(err) || attempt > 5 {
			return err
		}
	}
	if l := labelList(h.Spec.Components.Worker.Labels); l != "" {
		say("%s is labelled %s", name, l)
	} else {
		say("%s has no labels", name)
	}
	if len(set) > 0 || len(remove) > 0 {
		say("silos already on %s stay there; a waiting silo whose hostSelector matches now is placed", name)
	}
	return nil
}

// labelList is labels as K=V, sorted, comma-separated ("" for none).
func labelList(labels map[string]string) string {
	out := make([]string, 0, len(labels))
	for k, v := range labels {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}
