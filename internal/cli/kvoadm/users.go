package kvoadm

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"kevaso.com/core/internal/admconfig"
	"kevaso.com/core/internal/invite"
	"kevaso.com/core/internal/kvoconfig"
	"kevaso.com/core/internal/users"
)

// usersCmd runs kvoadm users invite|list|disable|delete, as the cluster-admin of a cluster folder (--cluster).
//
//	kvoadm users invite NAME [--group G]… [-n NS --role role/NAME|clusterrole/NAME | --cluster-role NAME] [--ttl 15m] [--replace] [--cluster NAME]
//	kvoadm users list                 last seen, oldest first
//	kvoadm users disable NAME
//	kvoadm users delete NAME
//	kvoadm users resign [USER@]ADDRESS --name USER [--kvo | --revoke-older] [--cluster NAME]
//	  (the admin certificate in the cluster folder; --kvo: kvo's plain user certificate;
//	  --revoke-older: every older certificate of USER, admin or kvo's, is refused from then on)
func usersCmd(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("users needs invite, list, disable, delete or resign")
	}
	if args[0] == "resign" {
		return usersResign(ctx, args[1:], stdin, stdout)
	}
	var groups, rest []string
	var namespace, role, clusterRole, ttl, kctx string
	var replace bool
	for i := 1; i < len(args); i++ {
		a := args[i]
		val := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", a)
			}
			i++
			return args[i], nil
		}
		var err error
		var v string
		switch a {
		case "--group":
			v, err = val()
			groups = append(groups, v)
		case "--namespace", "-n":
			namespace, err = val()
		case "--role":
			role, err = val()
		case "--cluster-role":
			clusterRole, err = val()
		case "--ttl":
			ttl, err = val()
		case "--cluster":
			kctx, err = val()
		case "--replace":
			replace = true
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("unknown flag %s", a)
			}
			rest = append(rest, a)
		}
		if err != nil {
			return err
		}
	}
	c, kc, err := adminClient(ctx, kctx)
	if err != nil {
		return err
	}
	_ = kc
	switch args[0] {
	case "invite":
		if len(rest) != 1 {
			return errors.New("users invite needs NAME")
		}
		return invite.Create(ctx, c, kc.Server(), invite.Request{User: rest[0], Groups: groups, Namespace: namespace, Role: role, ClusterRole: clusterRole, TTL: ttl, Replace: replace}, stdout)
	case "list":
		return users.List(ctx, c, stdout)
	case "disable":
		if len(rest) != 1 {
			return errors.New("users disable needs NAME")
		}
		return users.Disable(ctx, c, rest[0], stdout)
	case "delete":
		if len(rest) != 1 {
			return errors.New("users delete needs NAME")
		}
		return users.Delete(ctx, c, rest[0], stdout)
	}
	return fmt.Errorf("unknown users command %q", args[0])
}

// usersResign signs a new client certificate over SSH and stores it on the named context.
// The key is made here. The control plane only sees the request.
func usersResign(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	var name, kctx string
	var forKvo, revokeOlder bool
	var rest []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--kvo":
			forKvo = true
		case "--revoke-older":
			revokeOlder = true
		case "--name":
			if i+1 >= len(args) {
				return errors.New("--name needs a value")
			}
			i++
			name = args[i]
		case "--cluster":
			if i+1 >= len(args) {
				return errors.New("--cluster needs a value")
			}
			i++
			kctx = args[i]
		default:
			rest = append(rest, args[i])
		}
	}
	if name == "" {
		return errors.New("users resign needs --name USER")
	}
	if forKvo && revokeOlder {
		return errors.New("--revoke-older replaces the admin certificate; it doesn't go with --kvo")
	}
	o, err := parseTarget(rest)
	if err != nil {
		return err
	}
	kc, err := loadCluster(ctx, kctx)
	if err != nil {
		return err
	}
	prepareTarget(kc, &o)
	if err := needCredential(o); err != nil {
		return err
	}
	conn, _, err := dialHost(ctx, o, bufio.NewReader(stdin), stdin, stdout)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if forKvo { // kvo's plain user certificate, into kvo's context of the cluster's name
		keyPEM, certPEM, _, err := signUserOverSSHAs(ctx, conn, name, userRole)
		if err != nil {
			return err
		}
		path, err := kvoconfig.Path()
		if err != nil {
			return err
		}
		cfg, err := kvoconfig.Load(path)
		if err != nil {
			return err
		}
		c, ok := cfg.Contexts[kc.Cluster()]
		if !ok { // a second admin's first kvo: set it up as kvoadm system install does for the first
			admin, err := kc.Client()
			if err != nil {
				return fmt.Errorf("%w (run kvoadm users resign %s --name %s first, for your admin certificate)", err, o.Address, name)
			}
			say := func(f string, a ...any) { _, _ = fmt.Fprintf(stdout, "→ "+f+"\n", a...) }
			target := o.Address // a host's name, as typed
			if !kc.HasHost(o.Address) && o.User != "" {
				target = o.User + "@" + o.Address
			}
			return kvoUser(ctx, admin, conn, name, kc.Cluster(), kc.Server(), target, kc.CAPEM(), path, say)
		}
		if c.Certificate == "" || c.Key == "" {
			return fmt.Errorf("kvo context %s in %s has no certificate to replace", kc.Cluster(), path)
		}
		if err := installResignedCert(c.Key, c.Certificate, keyPEM, certPEM); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "kvo certificate for %s written to context %s\n", name, kc.Cluster())
		return nil
	}
	keyPEM, certPEM, _, err := signUserOverSSHOpts(ctx, conn, name, "", revokeOlder)
	if err != nil {
		return err
	}
	if err := kc.Update(func(c *admconfig.Config) error {
		if c.Local.Certificate == "" || c.Local.Key == "" {
			c.Local.Certificate, c.Local.Key = "admin.crt", "admin.key"
		}
		if c.Local.Admin == "" {
			c.Local.Admin = name
		}
		// A new admin's first run on this machine: their key, and the host key they just checked.
		if c.Local.SSHKey == "" && o.SSHKey != "" {
			if abs, err := filepath.Abs(o.SSHKey); err == nil {
				c.Local.SSHKey = abs
			}
		}
		if c.HasHost(o.Address) {
			c.RecordHost(o.Address, "", conn.Fingerprint)
		}
		return installResignedCert(c.File(c.Local.Key), c.File(c.Local.Certificate), keyPEM, certPEM)
	}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "certificate for %s written to cluster %s (%s)\n", name, kc.Cluster(), kc.Folder())
	if revokeOlder {
		_, _ = fmt.Fprintf(stdout, "every older certificate of %s, admin or kvo's, is refused from now on (kvo's new one: kvoadm users resign %s --name %s --kvo)\n", name, o.Address, name)
	}
	return nil
}

// installResignedCert writes the new key and certificate where the context reads them.
func installResignedCert(keyPath, certPath string, keyPEM, certPEM []byte) error {
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return os.WriteFile(certPath, certPEM, 0o644)
}
