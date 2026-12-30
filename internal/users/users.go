// Package users is users list, disable and delete, which kvo and kvoadm both run through the API
// (/admin/users: list, update and delete users; a cluster admin has them all). Invites are
// package invite.
package users

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"text/tabwriter"

	"kevaso.com/core/api/client"
)

// List prints the cluster's people, those seen longest ago first (never-seen ones on top): their
// groups, whether they're disabled, when they joined and when they last signed in. The ones on
// top are the ones to clean up.
func List(ctx context.Context, c *client.Client, out io.Writer) error {
	var got struct{ Items []client.User }
	if err := c.Call(ctx, http.MethodGet, "/admin/users", nil, &got); err != nil {
		return err
	}
	sort.SliceStable(got.Items, func(a, b int) bool {
		x, y := got.Items[a], got.Items[b]
		if !x.LastSeen.Equal(y.LastSeen) {
			return x.LastSeen.Before(y.LastSeen)
		}
		return x.Name < y.Name
	})
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tGROUPS\tSTATUS\tCREATED\tLAST SEEN")
	for _, u := range got.Items {
		st := "active"
		if u.Disabled {
			st = "disabled"
		}
		g := strings.Join(u.Groups, ",")
		if g == "" {
			g = "-"
		}
		seen := "never"
		if !u.LastSeen.IsZero() {
			seen = u.LastSeen.Local().Format("2006-01-02 15:04")
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", u.Name, g, st, u.Created.Local().Format("2006-01-02"), seen)
	}
	return tw.Flush()
}

// Disable turns a person's account off and ends their sessions.
func Disable(ctx context.Context, c *client.Client, name string, out io.Writer) error {
	if name == "" {
		return errors.New("users disable needs NAME")
	}
	if err := c.Call(ctx, http.MethodPost, "/admin/users/"+url.PathEscape(name)+"/disable", nil, nil); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "→ %s is disabled; their sessions ended\n", name)
	return nil
}

// Delete removes a person: their account, sessions and invites. Their role bindings stay (they
// are cluster objects); it lists the ones it can read, to delete by hand or keep for a re-invite.
func Delete(ctx context.Context, c *client.Client, name string, out io.Writer) error {
	if name == "" {
		return errors.New("users delete needs NAME")
	}
	if err := c.Call(ctx, http.MethodDelete, "/admin/users/"+url.PathEscape(name), nil, nil); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "→ %s is deleted; their sessions ended and their invites are gone\n", name)
	left := bindingsOf(ctx, c, name)
	if len(left) > 0 {
		_, _ = fmt.Fprintf(out, "→ role bindings that still name %s (kept; a new %s would get them):\n", name, name)
		for _, b := range left {
			_, _ = fmt.Fprintf(out, "    %s\n", b)
		}
	}
	return nil
}

// bindingsOf lists the RoleBindings (namespace/name) and ClusterRoleBindings with a User subject
// name. Best effort: kinds the caller can't list are skipped.
func bindingsOf(ctx context.Context, c *client.Client, name string) []string {
	var out []string
	for _, kind := range []string{"ClusterRoleBinding", "RoleBinding"} {
		l, err := c.List(ctx, kind, "")
		if err != nil {
			continue
		}
		for _, raw := range l.Items {
			var b struct {
				Metadata struct{ Name, Namespace string }
				Subjects []struct{ Kind, Name string }
			}
			if json.Unmarshal(raw, &b) != nil {
				continue
			}
			for _, sub := range b.Subjects {
				if sub.Kind == "User" && sub.Name == name {
					ref := strings.ToLower(kind) + " " + b.Metadata.Name
					if b.Metadata.Namespace != "" {
						ref = strings.ToLower(kind) + " " + b.Metadata.Namespace + "/" + b.Metadata.Name
					}
					out = append(out, ref)
					break
				}
			}
		}
	}
	return out
}
