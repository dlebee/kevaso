// Package sshboot sets up a fresh machine over SSH, once, the way research E016–E018 proved:
//
//  1. Host key first: pinned (--host-key SHA256:…) or shown and confirmed on first contact, through a
//     probe connection that sends no credentials. Only then is the password read.
//  2. The root password (if that's what the provider gave) is used for one connection, pinned to the
//     confirmed key, and never stored, logged or put in a command.
//  3. Harden: install an SSH key, switch sshd to key-only, rotate the root password to a random value
//     nobody ever sees.
//  4. Install binaries only after their signature verifies on the host itself.
//
// Every command runs through Conn.Run; file contents always travel on stdin, never in arguments.
package sshboot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// HostKeyPolicy decides which host key to trust.
type HostKeyPolicy struct {
	// Pin is the expected fingerprint (SHA256:…). If set, any other key aborts the connection.
	Pin string
	// Confirm is asked on first contact when Pin is empty. Returning false aborts before any
	// credential is used.
	Confirm func(keyType, fingerprint string) bool
	// Algorithm is the host key type to ask for, so a provider's ED25519 fingerprint can match
	// (default ed25519; E016 found Go otherwise negotiates ECDSA on Ubuntu 24.04).
	Algorithm string
}

// Auth is how to log in: a key, or a password read only after the host key is trusted.
type Auth struct {
	Signer   ssh.Signer
	Password func() (string, error)
}

// Target is where to connect.
type Target struct {
	Addr string // host:port
	User string // default root
	// Wait is how long a connection is tried again while it fails before authentication (refused,
	// reset, dropped mid-handshake, no answer: a fresh machine's sshd restarting during
	// cloud-init): 0 is DefaultWait, negative is one attempt. A failed login or an untrusted host
	// key is final at once.
	Wait time.Duration
	// Waiting, when set, hears why it waits (once, then about every WaitingEvery).
	Waiting func(reason string)
}

// DefaultWait is how long Connect keeps trying a machine whose SSH isn't answering yet.
const DefaultWait = 60 * time.Second

// WaitingEvery is how often Waiting hears that it still waits.
var WaitingEvery = 15 * time.Second

// backoff is the pause before each retry: 1, 2, 4, 8, then 10 s.
var backoff = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 10 * time.Second}

// transient says why err is worth another try (the machine's SSH isn't answering yet), "" when
// it isn't: only failures of the connection itself, before any authentication, are; a refused
// login, an untrusted host key, or anything else is final.
func transient(err error) string {
	var ne net.Error
	switch {
	case err == nil, errors.Is(err, ErrHostKey), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return ""
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "no route to it"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "connection closed during the handshake"
	case errors.As(err, &ne) && ne.Timeout():
		return "no answer in time"
	}
	// Elsewhere (Windows) the socket's own codes differ: any failure of the connection itself.
	var op *net.OpError
	if errors.As(err, &op) {
		switch op.Op {
		case "dial":
			return "not accepting connections"
		case "read", "write":
			return "connection cut during the handshake"
		}
	}
	return ""
}

// retry runs attempt until it succeeds, fails for good, or t.Wait is spent: between attempts it
// pauses (backoff) and tells t.Waiting why, once, then about every WaitingEvery.
func retry(ctx context.Context, t Target, attempt func() error) error {
	wait := t.Wait
	if wait == 0 {
		wait = DefaultWait
	}
	start := time.Now()
	var said time.Time
	for n := 0; ; n++ {
		err := attempt()
		why := transient(err)
		if why == "" || ctx.Err() != nil {
			return err
		}
		pause := backoff[min(n, len(backoff)-1)]
		if wait < 0 || time.Since(start)+pause > wait {
			return err
		}
		if t.Waiting != nil && (said.IsZero() || time.Since(said) >= WaitingEvery) {
			t.Waiting(why)
			said = time.Now()
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(pause):
		}
	}
}

// Conn is an SSH connection to the machine being set up.
type Conn struct {
	c           *ssh.Client
	Fingerprint string // the host key it's pinned to
	// Sudo runs every command through `sudo -n` (logged in as a user with passwordless sudo, e.g.
	// a cloud image's default user, instead of root).
	Sudo bool
	// Progress, when set, hears how InstallBinary's upload of the program is going (a 60 MB
	// kevasod takes minutes on a slow uplink): bytes sent of total, every tenth and at the end.
	Progress func(name string, sent, total int64)
}

// ErrHostKey: the host key wasn't the pinned one, or wasn't confirmed.
var ErrHostKey = errors.New("host key not trusted")

func (p HostKeyPolicy) algorithm() string {
	if p.Algorithm != "" {
		return p.Algorithm
	}
	return ssh.KeyAlgoED25519
}

func pinned(fp string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, k ssh.PublicKey) error {
		if got := ssh.FingerprintSHA256(k); got != fp {
			return fmt.Errorf("%w: got %s, expected %s", ErrHostKey, got, fp)
		}
		return nil
	}
}

func dial(ctx context.Context, addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	var d net.Dialer
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = nc.SetDeadline(dl)
	}
	cc, chans, reqs, err := ssh.NewClientConn(nc, addr, cfg)
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	_ = nc.SetDeadline(time.Time{})
	return ssh.NewClient(cc, chans, reqs), nil
}

// Connect establishes a connection whose host key is trusted before any credential is used.
func Connect(ctx context.Context, t Target, policy HostKeyPolicy, auth Auth) (*Conn, error) {
	if t.User == "" {
		t.User = "root"
	}
	fp := policy.Pin
	if fp == "" {
		if policy.Confirm == nil {
			return nil, fmt.Errorf("%w: no pinned fingerprint and no way to confirm one", ErrHostKey)
		}
		// Probe with no credentials: we only want the server's key. The handshake gets far enough to
		// show it, then fails auth (or our callback stops it) — either way nothing secret was sent.
		var seen ssh.PublicKey
		probe := &ssh.ClientConfig{
			User:              t.User,
			HostKeyAlgorithms: []string{policy.algorithm()},
			Timeout:           15 * time.Second,
			HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
				seen = k
				return errors.New("probe only")
			},
		}
		// A freshly booted machine's sshd may drop the first connections: tried again (retry).
		lastErr := retry(ctx, t, func() error {
			c, err := dial(ctx, t.Addr, probe)
			if err == nil {
				_ = c.Close()
			}
			if seen != nil {
				return nil
			}
			return err
		})
		if seen == nil {
			return nil, fmt.Errorf("couldn't read the host key of %s: %v", t.Addr, lastErr)
		}
		fp = ssh.FingerprintSHA256(seen)
		if !policy.Confirm(seen.Type(), fp) {
			return nil, fmt.Errorf("%w: %s not confirmed", ErrHostKey, fp)
		}
	}
	var methods []ssh.AuthMethod
	switch {
	case auth.Signer != nil:
		methods = append(methods, ssh.PublicKeys(auth.Signer))
	case auth.Password != nil:
		// Read lazily: only after the host key passed the callback for THIS connection; and once,
		// so a connection tried again (retry) never asks again.
		var once sync.Once
		var pw string
		var pwErr error
		methods = append(methods, ssh.PasswordCallback(func() (string, error) {
			once.Do(func() { pw, pwErr = auth.Password() })
			return pw, pwErr
		}))
	default:
		return nil, errors.New("no SSH key and no password")
	}
	cfg := &ssh.ClientConfig{
		User:              t.User,
		Auth:              methods,
		HostKeyCallback:   pinned(fp),
		HostKeyAlgorithms: []string{policy.algorithm()},
		Timeout:           15 * time.Second,
	}
	var c *ssh.Client
	err := retry(ctx, t, func() (err error) {
		c, err = dial(ctx, t.Addr, cfg)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &Conn{c: c, Fingerprint: fp}, nil
}

// Close closes the connection.
func (c *Conn) Close() error { return c.c.Close() }

// Listen listens on the host (a remote forward): a connection to addr there reaches the returned
// listener here.
func (c *Conn) Listen(network, addr string) (net.Listener, error) { return c.c.Listen(network, addr) }

// Run runs a shell command on the host, with stdin, and returns its combined output.
func (c *Conn) Run(ctx context.Context, cmd string, stdin []byte) ([]byte, error) {
	var r io.Reader
	if stdin != nil {
		r = bytes.NewReader(stdin)
	}
	return c.run(ctx, cmd, r)
}

func (c *Conn) run(ctx context.Context, cmd string, stdin io.Reader) ([]byte, error) {
	s, err := c.c.NewSession()
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.Close() }()
	if stdin != nil {
		s.Stdin = stdin
	}
	type result struct {
		out []byte
		err error
	}
	if c.Sudo {
		cmd = "sudo -n sh -c " + Quote(cmd)
	}
	done := make(chan result, 1)
	go func() {
		out, err := s.CombinedOutput(cmd) // stdout and stderr through one synchronized writer
		done <- result{out, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return r.out, fmt.Errorf("%s: %w: %s", firstWord(cmd), r.err, strings.TrimSpace(string(r.out)))
		}
		return r.out, nil
	case <-ctx.Done():
		_ = s.Signal(ssh.SIGKILL)
		return nil, ctx.Err()
	}
}

func firstWord(cmd string) string {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return "command"
	}
	return f[0]
}

// Quote quotes a string for a POSIX shell.
func Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Upload writes data to path on the host (atomically, via a temp file), with mode.
func (c *Conn) Upload(ctx context.Context, path string, data []byte, mode uint32) error {
	return c.upload(ctx, path, bytes.NewReader(data), mode)
}

func (c *Conn) upload(ctx context.Context, path string, data io.Reader, mode uint32) error {
	tmp := path + ".kvo-tmp"
	cmd := fmt.Sprintf("umask 077 && cat > %s && chmod %04o %s && mv -f %s %s", Quote(tmp), mode, Quote(tmp), Quote(tmp), Quote(path))
	_, err := c.run(ctx, cmd, data)
	return err
}

// ProgressReader reads data and tells progress how much of it has been read: about every tenth of
// it, and once at the end.
type ProgressReader struct {
	r                 io.Reader
	sent, next, total int64
	progress          func(sent, total int64)
}

// NewProgressReader reads data, telling progress as it goes.
func NewProgressReader(data []byte, progress func(sent, total int64)) *ProgressReader {
	t := int64(len(data))
	return &ProgressReader{r: bytes.NewReader(data), total: t, next: min(max(t/10, 1), t), progress: progress}
}

func (p *ProgressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.sent += int64(n)
		if p.sent >= p.next {
			p.progress(p.sent, p.total)
			p.next = p.sent + max(p.total/10, 1)
			if p.sent < p.total {
				p.next = min(p.next, p.total)
			}
		}
	}
	return n, err
}

// SSHDDropIn makes root key-only (E016).
const SSHDDropIn = `# written by kvoadm: key-only root login from now on
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
`

// RotateRootPassword replaces root's password with a random value generated on the host and never
// transmitted (E017).
const RotateRootPassword = `set -o pipefail; head -c 48 /dev/urandom | base64 -w0 | sed 's/^/root:/' | chpasswd`

// HardenOptions are the extra hardening steps, each only when asked for (people don't expect
// their root password changed or their password logins turned off).
type HardenOptions struct {
	DisablePasswordLogin bool // sshd: keys only, root by key only (E016)
	ChangeRootPassword   bool // a random root password generated on the host, never sent (E017)
}

// AuthorizeKey adds authorizedKey to root's authorized_keys (once; the key travels on stdin).
func (c *Conn) AuthorizeKey(ctx context.Context, authorizedKey []byte) error {
	_, err := c.Run(ctx, `umask 077 && mkdir -p /root/.ssh && touch /root/.ssh/authorized_keys && `+
		`k=$(cat) && (grep -qxF "$k" /root/.ssh/authorized_keys || printf '%s\n' "$k" >> /root/.ssh/authorized_keys)`,
		bytes.TrimSpace(authorizedKey))
	if err != nil {
		return fmt.Errorf("install SSH key: %w", err)
	}
	return nil
}

// Harden does the extra hardening steps o asks for.
func (c *Conn) Harden(ctx context.Context, o HardenOptions) error {
	if o.DisablePasswordLogin {
		if _, err := c.Run(ctx, "cat > /etc/ssh/sshd_config.d/00-kevaso.conf && sshd -t && (systemctl reload ssh || systemctl reload sshd)", []byte(SSHDDropIn)); err != nil {
			return fmt.Errorf("sshd key-only: %w", err)
		}
	}
	if o.ChangeRootPassword {
		if _, err := c.Run(ctx, "bash -c "+Quote(RotateRootPassword), nil); err != nil {
			return fmt.Errorf("change root password: %w", err)
		}
	}
	return nil
}

// Paths on the host.
const (
	SigningKeyPath = "/etc/kevaso/release.pub" // pinned at bootstrap
	StagingDir     = "/var/lib/kevaso/staging"
	InstallDir     = "/usr/local/bin"
)

// ErrSignature: the binary didn't verify on the host; nothing was installed.
var ErrSignature = errors.New("signature check failed on the host")

// InstallBinary pushes a binary and its ed25519 signature, verifies it on the host with the pinned
// public key (stock openssl, E018), and only then installs it to InstallDir/name.
func (c *Conn) InstallBinary(ctx context.Context, name string, data, sig []byte) error {
	_, err := c.InstallBinaryChecked(ctx, name, data, sig, "")
	return err
}

// InstallBinaryChecked is InstallBinary that, once the signature verifies and before anything is
// replaced, runs the staged program with args and returns what it printed. A program built for
// another OS or CPU fails there, and the one in place keeps running. Empty args: no run.
func (c *Conn) InstallBinaryChecked(ctx context.Context, name string, data, sig []byte, args string) (string, error) {
	staged := StagingDir + "/" + name
	if _, err := c.Run(ctx, "mkdir -p "+StagingDir+" && chmod 0700 "+StagingDir, nil); err != nil {
		return "", err
	}
	var prog io.Reader = bytes.NewReader(data)
	if c.Progress != nil {
		prog = NewProgressReader(data, func(sent, total int64) { c.Progress(name, sent, total) })
	}
	if err := c.upload(ctx, staged, prog, 0o600); err != nil {
		return "", err
	}
	if err := c.Upload(ctx, staged+".sig", sig, 0o600); err != nil {
		return "", err
	}
	goos, _ := c.OS(ctx)
	if _, err := c.Run(ctx, VerifyCommand(goos, staged), nil); err != nil {
		_, _ = c.Run(ctx, "rm -f "+Quote(staged)+" "+Quote(staged+".sig"), nil)
		return "", fmt.Errorf("%s: %w", name, ErrSignature)
	}
	var ran string
	if args != "" {
		o, err := c.Run(ctx, "chmod 0700 "+Quote(staged)+" && "+Quote(staged)+" "+args, nil)
		if err != nil {
			_, _ = c.Run(ctx, "rm -f "+Quote(staged)+" "+Quote(staged+".sig"), nil)
			return "", fmt.Errorf("%s doesn't run on this host (built for another OS or CPU?): %w", name, err)
		}
		ran = string(o)
	}
	if goos == "darwin" { // Apple Silicon macOS has no /usr/local/bin until something makes it
		if _, err := c.Run(ctx, "mkdir -p "+InstallDir, nil); err != nil {
			return "", err
		}
	}
	_, err := c.Run(ctx, fmt.Sprintf("install -m 0755 %s %s/%s && rm -f %s %s", Quote(staged), InstallDir, name, Quote(staged), Quote(staged+".sig")), nil)
	return ran, err
}

// PinSigningKey writes the public key binaries must verify against.
func (c *Conn) PinSigningKey(ctx context.Context, pubPEM []byte) error {
	if _, err := c.Run(ctx, "mkdir -p /etc/kevaso", nil); err != nil {
		return err
	}
	return c.Upload(ctx, SigningKeyPath, pubPEM, 0o644)
}

// InstallUnit writes a systemd unit and enables and starts it.
func (c *Conn) InstallUnit(ctx context.Context, name string, unit []byte) error {
	if err := c.Upload(ctx, "/etc/systemd/system/"+name, unit, 0o644); err != nil {
		return err
	}
	_, err := c.Run(ctx, "systemctl daemon-reload && systemctl enable --now "+Quote(name)+" && systemctl restart "+Quote(name), nil)
	return err
}
