package kvoadm

import (
	"fmt"
	"io"
	"strconv"
	"time"

	"kevaso.com/core/internal/sshboot"
)

// sshFlag reads the login flags every command that logs in to a machine shares (--ssh-key,
// --host-key, --ssh-port, --ssh-wait): handled is false for any other flag.
func sshFlag(o *InitOptions, a string, next func() (string, error)) (handled bool, err error) {
	switch a {
	case "--ssh-key":
		o.SSHKey, err = next()
	case "--host-key":
		o.HostKey, err = next()
	case "--ssh-port":
		var v string
		if v, err = next(); err == nil {
			o.SSHPort, err = strconv.Atoi(v)
		}
	case "--ssh-wait":
		var v string
		if v, err = next(); err == nil {
			var d time.Duration
			if d, err = parseSSHWait(v); err == nil {
				o.SSHWait = &d
			}
		}
	default:
		return false, nil
	}
	return true, err
}

// parseSSHWait reads --ssh-wait: a duration (90s, 2m) or whole seconds; 0 tries once.
func parseSSHWait(v string) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if err != nil {
		n, nerr := strconv.Atoi(v)
		if nerr != nil {
			return 0, fmt.Errorf("--ssh-wait %q: a duration (90s, 2m) or seconds", v)
		}
		d = time.Duration(n) * time.Second
	}
	if d < 0 {
		return 0, fmt.Errorf("--ssh-wait %q: 0 or more (0 tries once)", v)
	}
	return d, nil
}

// sshTarget is where dialHost connects, with how long it waits for a machine whose SSH isn't
// answering yet (--ssh-wait; sshboot.DefaultWait when not given) and what it says meanwhile.
func (o InitOptions) sshTarget(addr string, out io.Writer) sshboot.Target {
	t := sshboot.Target{Addr: addr, User: o.User}
	if o.SSHWait != nil {
		t.Wait = *o.SSHWait
		if t.Wait == 0 {
			t.Wait = -1 // one attempt
		}
	}
	host := o.Name
	if host == "" {
		host = o.Address
	}
	t.Waiting = func(reason string) {
		_, _ = fmt.Fprintf(out, "→ waiting for SSH on %s (%s): %s\n", host, addr, reason)
	}
	return t
}
