// Package users is users list and users disable, which kvo and kvoadm both run through the API
// (/admin/users: list users, update users; a cluster admin has both). Invites are package invite.
package users

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"text/tabwriter"

	"kevaso.com/core/api/client"
)

// List prints the cluster's people: their groups, whether they're disabled, when they joined.
func List(ctx context.Context, c *client.Client, out io.Writer) error {
	var got struct{ Items []client.User }
	if err := c.Call(ctx, http.MethodGet, "/admin/users", nil, &got); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tGROUPS\tSTATUS\tCREATED")
	for _, u := range got.Items {
		st := "active"
		if u.Disabled {
			st = "disabled"
		}
		g := strings.Join(u.Groups, ",")
		if g == "" {
			g = "-"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.Name, g, st, u.Created.Local().Format("2006-01-02"))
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
