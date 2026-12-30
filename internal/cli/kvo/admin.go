package kvo

import (
	"context"
	"errors"
	"fmt"
	"io"

	"kevaso.com/core/api/client"
	"kevaso.com/core/internal/hostops"
	"kevaso.com/core/internal/invite"
	"kevaso.com/core/internal/users"
)

// usersCommand is kvo users invite|list|disable|delete, the same commands as kvoadm's. The control plane
// allows them by role (create invites, list users, update users: a cluster admin has them all),
// however the caller signed in: no kvoadm or SSH needed.
//
//	kvo users invite NAME [--group G]… [-n NS --role role/NAME|clusterrole/NAME | --cluster-role NAME] [--ttl D] [--replace]
//	kvo users list                 last seen, oldest first
//	kvo users disable NAME
//	kvo users delete NAME
//
// Inviting a name that exists gives that person a new code (and turns them back on); --replace
// also ends their sessions and drops their older invites, so only the new code works.
func usersCommand(ctx context.Context, c *client.Client, o opts, stdout io.Writer) error {
	const usage = "users invite NAME [--group G]… [-n NS --role role/NAME|clusterrole/NAME | --cluster-role NAME] [--ttl D] [--replace] | users list | users disable NAME | users delete NAME"
	if len(o.args) == 0 {
		return errors.New(usage)
	}
	switch o.args[0] {
	case "invite":
		if len(o.args) != 2 {
			return errors.New("users invite needs NAME (kvo users invite NAME [-n NS --role role/NAME|clusterrole/NAME | --cluster-role NAME])")
		}
		return invite.Create(ctx, c, o.ctxServer, invite.Request{User: o.args[1], Groups: o.groups, Namespace: o.namespace, Role: o.role, ClusterRole: o.clusterRole, TTL: o.ttl, Replace: o.replace}, stdout)
	case "list":
		return users.List(ctx, c, stdout)
	case "disable":
		if len(o.args) != 2 {
			return errors.New("users disable needs NAME")
		}
		return users.Disable(ctx, c, o.args[1], stdout)
	case "delete":
		if len(o.args) != 2 {
			return errors.New("users delete needs NAME")
		}
		return users.Delete(ctx, c, o.args[1], stdout)
	case "resign":
		return errors.New("users resign signs a certificate over SSH: it is kvoadm users resign HOST --name USER, from the cluster folder")
	}
	return fmt.Errorf("unknown users command %q (%s)", o.args[0], usage)
}

// hostCommand is kvo host list|drain|uncordon, the same commands as kvoadm's. list needs list on
// hosts; drain and uncordon need update on hosts, and drain update on silos/status too (a cluster
// admin has them). The rest of kvoadm host acts on the machine itself, over SSH.
func hostCommand(ctx context.Context, c *client.Client, o opts, stdout io.Writer) error {
	const usage = "host list | host drain NAME | host uncordon NAME"
	if len(o.args) == 0 {
		return errors.New(usage)
	}
	switch o.args[0] {
	case "list":
		if len(o.args) != 1 {
			return errors.New("host list takes no arguments")
		}
		hosts, err := hostops.List(ctx, c)
		if err != nil {
			return err
		}
		return hostops.PrintList(hosts, stdout)
	case "drain", "uncordon":
		if len(o.args) != 2 {
			return fmt.Errorf("host %s needs NAME", o.args[0])
		}
		return hostops.Drain(ctx, c, o.args[1], o.args[0] == "uncordon", stdout)
	case "label":
		return errors.New("a host's labels: kvo label host NAME KEY=VALUE … (KEY- removes one)")
	}
	return fmt.Errorf("unknown host command %q: kvo has %s; the rest of host acts on the machine and is kvoadm host", o.args[0], usage)
}
