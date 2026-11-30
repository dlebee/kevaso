package kvo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"strings"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/hostops"
)

const labelUsage = "kvo label KIND NAME KEY=VALUE … [KEY- …] [-n NS]   set labels on any object (KEY- removes one)"

// ParseLabels reads kvo label's KEY=VALUE (set) and KEY- (remove) arguments: at least one, each
// key said once, none under kevaso.com/ (Kevaso's own), keys and values as v1.HostLabelProblems
// wants them. Pure.
func ParseLabels(args []string) (set map[string]string, remove []string, err error) {
	if len(args) == 0 {
		return nil, nil, errors.New("label needs KEY=VALUE to set a label, or KEY- to remove one\n" + labelUsage)
	}
	set = map[string]string{}
	for _, a := range args {
		k, v, isSet := strings.Cut(a, "=")
		switch {
		case isSet:
			set[k] = v
		case strings.HasSuffix(a, "-") && len(a) > 1:
			k = strings.TrimSuffix(a, "-")
			remove = append(remove, k)
		default:
			return nil, nil, fmt.Errorf("%q: want KEY=VALUE to set a label, or KEY- to remove one\n%s", a, labelUsage)
		}
		if v1.IsSystemLabel(k) {
			return nil, nil, errors.New(v1.SystemLabelRefusal(k))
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

// label is kvo label KIND NAME KEY=VALUE … [KEY- …] [-n NS].
func label(ctx context.Context, c *client.Client, o opts, stdout io.Writer) error {
	if len(o.args) < 2 {
		return errors.New(labelUsage)
	}
	set, remove, err := ParseLabels(o.args[2:])
	if err != nil {
		return err
	}
	k, err := resolveKind(ctx, c, o.args[0])
	if err != nil {
		return err
	}
	ns := ""
	if k.Scope == v1.Namespaced {
		ns = defaultNS(o)
	}
	return Label(ctx, c, k, ns, o.args[1], set, remove, stdout)
}

// Label sets and removes labels on one object and prints the labels it has then. It reads the
// object and writes it back at the version it read. When that version is gone, it reads again:
// if only the object's status moved (a host's heartbeat), it writes on the new copy; if anything
// else changed (someone else's edit), it is refused, never overwritten. The caller needs update
// on the kind (hosts: a cluster admin). set and remove come from ParseLabels; the API refuses a
// kevaso.com/ one on its own.
func Label(ctx context.Context, c *client.Client, k v1.KindInfo, namespace, name string, set map[string]string, remove []string, out io.Writer) error {
	ref := strings.ToLower(k.Kind) + "/" + name
	read := func() (meta.Object, error) {
		obj := k.New()
		return obj, c.Get(ctx, k.Kind, namespace, name, obj)
	}
	obj, err := read()
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		seen, err := withoutStatus(obj) // the copy as read, to compare with the next one
		if err != nil {
			return err
		}
		m := obj.GetObjectMeta()
		before := maps.Clone(m.Labels)
		if m.Labels == nil {
			m.Labels = map[string]string{}
		}
		maps.Copy(m.Labels, set)
		for _, key := range remove {
			delete(m.Labels, key)
		}
		if maps.Equal(before, m.Labels) {
			return printLabels(out, ref, m.Labels, false)
		}
		err = c.Update(ctx, obj)
		if err == nil {
			return printLabels(out, ref, obj.GetObjectMeta().Labels, k.Kind == "Host")
		}
		if !client.IsConflict(err) {
			return err
		}
		refused := fmt.Errorf("%s changed after it was read: nothing was written; run kvo label again", ref)
		if attempt >= 5 {
			return refused
		}
		if obj, err = read(); err != nil {
			return err
		}
		now, err := withoutStatus(obj)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(seen, now) { // someone else's edit, not only its status
			return refused
		}
	}
}

// withoutStatus is obj as JSON, without its status and resourceVersion: what an edit changes.
func withoutStatus(obj meta.Object) (map[string]any, error) {
	b, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	delete(m, "status")
	if md, ok := m["metadata"].(map[string]any); ok {
		delete(md, "resourceVersion")
	}
	return m, nil
}

func printLabels(out io.Writer, ref string, labels map[string]string, host bool) error {
	if l := hostops.LabelList(v1.UserLabels(labels)); l != "" {
		_, _ = fmt.Fprintf(out, "%s labelled %s\n", ref, l)
	} else {
		_, _ = fmt.Fprintf(out, "%s has no labels of its own\n", ref)
	}
	if host {
		_, _ = fmt.Fprintf(out, "silos already on %s stay there; a waiting silo whose hostSelector matches now is placed\n", strings.TrimPrefix(ref, "host/"))
	}
	return nil
}
