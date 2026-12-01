//go:build metal

package e2e

// Helpers for the lab tests (testbed/lab): a lab host over SSH, kvo and kvoadm run in process.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/cli/kvo"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/internal/sshboot"
	"kevaso.com/core/testbed/remote"
)

// labPlayBrowser does what a person does on the sign-in page. The invite code is
// posted and not logged.
func labPlayBrowser(authURL, code string) error {
	resp, err := http.Get(authURL)
	if err != nil {
		return err
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(page), "Sign in to Kevaso") {
		return errors.New("no sign-in page")
	}
	u, _ := url.Parse(authURL)
	form := url.Values{"invite": {code}}
	for _, k := range []string{"redirect_uri", "state", "code_challenge", "nonce"} {
		form.Set(k, u.Query().Get(k))
	}
	resp, err = http.PostForm("http://"+u.Host+client.PathLogin, form)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// --- lab worker ---------------------------------------------------------------

type labHost struct {
	user, addr, hostKey, internal string
	port                          int
}

type labNode struct {
	t        *testing.T
	d        *remote.Driver
	ctx      context.Context
	user     string
	addr     string
	hostKey  string
	keyFile  string
	port     int
	ownAddrs map[string]bool
}

func labGetHost(t *testing.T, ctx context.Context, admin, name string) labHost {
	t.Helper()
	out := labKvo(t, ctx, "", "get", "--context", admin, "host", name, "-o", "json")
	var h v1.Host
	if err := json.Unmarshal([]byte(jsonObject(out)), &h); err != nil {
		t.Fatalf("host %s: %v\n%s", name, err, out)
	}
	user, hostport, ok := strings.Cut(h.Annotations[kvoadm.AnnotationSSH], "@")
	if !ok {
		t.Fatalf("host %s has no %s annotation", name, kvoadm.AnnotationSSH)
	}
	addr, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		t.Fatalf("host %s ssh %q: %v", name, h.Annotations[kvoadm.AnnotationSSH], err)
	}
	port, err := strconv.Atoi(ps)
	if err != nil {
		t.Fatal(err)
	}
	pin := h.Annotations[kvoadm.AnnotationSSHHostKey]
	if !strings.HasPrefix(pin, "SHA256:") {
		t.Fatalf("host %s: ssh host key %q", name, pin)
	}
	return labHost{user: user, addr: addr, port: port, hostKey: pin, internal: h.Spec.InternalIP}
}

func labDial(t *testing.T, ctx context.Context, h labHost, keyFile string) *labNode {
	t.Helper()
	n := &labNode{t: t, ctx: ctx, d: remote.New(remote.Config{
		User: h.user, Address: h.addr, Port: h.port, KeyFile: keyFile, HostKey: h.hostKey,
	}), user: h.user, addr: h.addr, port: h.port, hostKey: h.hostKey, keyFile: keyFile}
	n.ownAddrs = map[string]bool{}
	for _, ip := range strings.Fields(n.must("hostname -I")) {
		n.ownAddrs[ip] = true
	}
	t.Logf("w1 %s via %s:%d (%s)", strings.TrimSpace(n.must("hostname")), h.addr, h.port, h.hostKey)
	return n
}

func (n *labNode) sh(script string) (string, error) {
	out, err := n.d.Run(n.ctx, script, nil)
	var exit *ssh.ExitError
	if err != nil && !errors.As(err, &exit) {
		out, err = n.d.Run(n.ctx, script, nil)
	}
	return out, err
}

func (n *labNode) must(script string) string {
	n.t.Helper()
	out, err := n.sh(script)
	if err != nil {
		n.t.Fatalf("on w1: %v\n%s", err, out)
	}
	return out
}

func (n *labNode) fatal(t *testing.T, what, detail string, secrets ...string) {
	t.Helper()
	j := labRedact(n.tail("kevasod.service"), secrets...)
	t.Fatalf("%s: %s\n--- journal ---\n%s", what, labRedact(detail, secrets...), j)
}

func (n *labNode) tail(unit string) string {
	out, _ := n.sh("journalctl -u " + sshboot.Quote(unit) + " -n 40 --no-pager -o cat")
	if len(out) > 4000 {
		out = out[len(out)-4000:]
	}
	return out
}

func (n *labNode) tcp(ip string) string {
	if net.ParseIP(ip).To4() == nil {
		return "ERROR"
	}
	out, err := n.sh("if timeout 4 bash -c 'echo >/dev/tcp/" + ip + "/6443'; then echo OPEN; else echo CLOSED; fi")
	if err != nil && !strings.Contains(out, "CLOSED") && !strings.Contains(out, "OPEN") {
		return "ERROR " + strings.TrimSpace(out)
	}
	if strings.Contains(out, "OPEN") {
		return "OPEN"
	}
	return "CLOSED"
}

var labInviteCode = regexp.MustCompile(`kvi_\S+`)

func labRedact(s string, secrets ...string) string {
	s = labInviteCode.ReplaceAllString(s, "kvi_…")
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[value]")
		}
	}
	return s
}

func oneLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 240 {
		s = s[:240]
	}
	return s
}

func labKvo(t *testing.T, ctx context.Context, stdin string, args ...string) string {
	t.Helper()
	out, code := labKvoCode(ctx, stdin, args...)
	if code != 0 {
		t.Fatalf("kvo %v: exit %d\n%s", args, code, labRedact(out))
	}
	return out
}

func labKvoCode(ctx context.Context, stdin string, args ...string) (string, int) {
	var o bytes.Buffer
	code := kvo.Run(ctx, args, strings.NewReader(stdin), &o, &o)
	return o.String(), code
}

func labKvoadm(t *testing.T, ctx context.Context, labDir string, args ...string) string {
	t.Helper()
	home := os.Getenv("HOME")
	if err := os.Setenv("HOME", labDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Setenv("HOME", home) }()
	var o bytes.Buffer
	code := kvoadm.Run(ctx, args, strings.NewReader(""), &o, &o)
	if code != 0 {
		t.Fatalf("kvoadm %s: exit %d\n%s", labCmd(args), code, labRedact(o.String()))
	}
	return o.String()
}

func labKvoadmCode(ctx context.Context, labDir string, args ...string) (string, int) {
	home := os.Getenv("HOME")
	_ = os.Setenv("HOME", labDir)
	defer func() { _ = os.Setenv("HOME", home) }()
	var o bytes.Buffer
	code := kvoadm.Run(ctx, args, strings.NewReader(""), &o, &o)
	return labRedact(o.String()), code
}

func labCmd(args []string) string {
	n := 2
	if len(args) < n {
		n = len(args)
	}
	return strings.Join(args[:n], " ")
}

func jsonObject(s string) string {
	i := strings.Index(s, "{")
	j := strings.LastIndex(s, "}")
	if i >= 0 && j > i {
		return s[i : j+1]
	}
	return s
}
