package integration

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/admconfig"
	"kevaso.com/core/internal/login"
)

// signInProxy is what ADR 0016 has a program on the machine be: it holds a sign-in to the cluster, answers on a Unix socket for /clusters/home/…, drops whatever
// credential its caller sends, and says for itself when it is switched off.
type signInProxy struct {
	sock      string
	off       atomic.Bool
	sentCreds atomic.Int32
}

// newSignInProxy holds a sign-in for user: a kvo login (an everyday user, by invite), or with
// asAdmin a cluster admin's client certificate, as kvoadm keeps one.
func newSignInProxy(t *testing.T, c *cluster, user string, asAdmin bool) *signInProxy {
	t.Helper()
	var bearer string
	var cert, key []byte
	if asAdmin {
		k, csr, err := client.NewKeyAndCSR(user)
		if err != nil {
			t.Fatal(err)
		}
		if cert, _, err = c.admin.SignUserCSR(c.ctx, user, csr); err != nil {
			t.Fatal(err)
		}
		key = k
	} else {
		tok, err := login.Login(c.ctx, c.url, c.ca, login.Options{Open: browser(t, c.invite(t, user))})
		if err != nil {
			t.Fatal(err)
		}
		bearer = tok.AccessToken
	}
	up, err := client.NewTLS(c.url, c.ca, cert, key)
	if err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse(c.url)
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.Transport = up.HTTP.Transport
	dir, _ := os.MkdirTemp("/tmp", "kvp") // a socket's path has to be short
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	p := &signInProxy{sock: filepath.Join(dir, "s")}
	ln, err := net.Listen("unix", p.sock)
	if err != nil {
		t.Fatal(err)
	}
	s := &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			p.sentCreds.Add(1)
		}
		r.Header.Del("Authorization")
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		say := func(code int, reason, msg string) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(client.HeaderProxyAnswer, reason)
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(client.Error{Code: code, Reason: reason, Message: msg})
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/clusters/home/")
		switch {
		case p.off.Load():
			say(http.StatusForbidden, client.ReasonProxyOff, "kvo is switched off in the test program")
		case !ok:
			say(http.StatusNotFound, client.ReasonProxyUnknownCluster, "the test program has no such cluster")
		case strings.HasPrefix(rest, "renew"):
			say(http.StatusForbidden, client.ReasonProxyRefused, "the test program doesn't pass certificates on")
		default:
			r.URL.Path, r.Host = "/"+rest, target.Host
			rp.ServeHTTP(w, r)
		}
	})}}
	rp.ModifyResponse = func(resp *http.Response) error { // the cluster can't speak for the proxy
		resp.Header.Del(client.HeaderProxyAnswer)
		return nil
	}
	s.Start()
	t.Cleanup(s.Close)
	return p
}

// kvo and kvoadm through a proxied context, end to end against a real API server with TLS and
// RBAC: the identity is the proxy's sign-in, kvo and kvoadm send no credential and keep none, what
// the proxy says for itself is said as it is, and kvoadm logs in to no machine.
func TestProxiedContextEndToEnd(t *testing.T) {
	c := newCluster(t)
	for _, n := range []string{"payments", "other"} {
		_ = c.admin.Create(c.ctx, ns(n))
	}
	if err := c.admin.Create(c.ctx, &v1.RoleBinding{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "RoleBinding"},
		ObjectMeta: meta.ObjectMeta{Name: "bob", Namespace: "payments"}, RoleRef: v1.RoleRef{Kind: "ClusterRole", Name: "editor"},
		Subjects: []v1.Subject{{Kind: "User", Name: "bob"}}}); err != nil {
		t.Fatal(err)
	}
	bob := newSignInProxy(t, c, "bob", false)

	home := t.TempDir()
	cfgPath := filepath.Join(home, "config.yaml")
	t.Setenv("KVO_CONFIG", cfgPath)
	t.Setenv("KVO_SERVER", "")
	t.Setenv("KVO_TOKEN", "")
	t.Setenv("KVO_TOKEN_STORE", "file")
	dropIn := filepath.Join(home, "config.d", "test-program.yaml")
	if err := os.MkdirAll(filepath.Dir(dropIn), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("current-context: app/home\ncontexts:\n  app/home:\n    proxy:\n      socket: '"+bob.sock+"'\n      cluster: home\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	kvoOK := func(args ...string) string {
		t.Helper()
		out, errs, code := run(c.ctx, kvoCmd, "", args...)
		if code != 0 {
			t.Fatalf("kvo %v: exit %d\n%s%s", args, code, out, errs)
		}
		return out
	}

	// Not used until the person picks it.
	if _, errs, code := run(c.ctx, kvoCmd, "", "auth", "whoami"); code == 0 || !strings.Contains(errs, "no current context") {
		t.Fatalf("used without kvo ctx: %d %s", code, errs)
	}
	kvoOK("ctx", "app/home")
	kvoOK("ns", "payments")
	if out := kvoOK("auth", "whoami"); !strings.Contains(out, "bob") {
		t.Fatalf("whoami: %s", out)
	}
	kvoOK("get", "silos")
	// Bob's RBAC, the cluster's answer passed on as it is.
	if out := kvoOK("auth", "can-i", "create", "silos"); !strings.HasPrefix(out, "yes") {
		t.Fatalf("can-i in payments: %s", out)
	}
	if out, errs, code := run(c.ctx, kvoCmd, "", "auth", "can-i", "create", "silos", "-n", "other"); code != 1 || !strings.HasPrefix(out, "no") {
		t.Fatalf("can-i in other: %d %s %s", code, out, errs)
	}
	// The proxy's own answers.
	bob.off.Store(true)
	if _, errs, code := run(c.ctx, kvoCmd, "", "get", "silos"); code == 0 || errs != "kvo: kvo is switched off in the test program\n" {
		t.Fatalf("off: %d %q", code, errs)
	}
	bob.off.Store(false)
	// kvo kept nothing: no token, no certificate, no CA, and the context stays the program's.
	for _, gone := range []string{"tokens", "contexts", "locks"} {
		if _, err := os.Stat(filepath.Join(home, gone)); err == nil {
			t.Errorf("kvo wrote %s for a proxied context", gone)
		}
	}
	if raw, _ := os.ReadFile(cfgPath); strings.Contains(string(raw), bob.sock) {
		t.Errorf("the program's context was copied into the config:\n%s", raw)
	}
	// The program takes its file away: the next command fails, and no other server is tried.
	if err := os.Remove(dropIn); err != nil {
		t.Fatal(err)
	}
	if _, errs, code := run(c.ctx, kvoCmd, "", "get", "silos"); code == 0 || !strings.Contains(errs, `no context "app/home"`) {
		t.Fatalf("after the file went: %d %s", code, errs)
	}

	// kvoadm: the admin's sign-in held by a program of its own, named in clusters.d.
	david := newSignInProxy(t, c, "david", true)
	root := t.TempDir()
	t.Setenv(admconfig.EnvHome, root)
	t.Setenv(admconfig.EnvCluster, "")
	t.Setenv(admconfig.EnvDir, "")
	t.Chdir(t.TempDir())
	kc := admconfig.New(root, "home")
	kc.Shared.Server, kc.Shared.CA = c.url, string(c.ca)
	fp, err := client.Fingerprint(c.ca)
	if err != nil {
		t.Fatal(err)
	}
	kc.Shared.Hosts = map[string]admconfig.SharedHost{"hv1": {Role: admconfig.RoleWorker, Addresses: []string{"root@192.0.2.9:22"}, HostKey: "SHA256:x"}}
	if err := kc.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, admconfig.ProxyDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, admconfig.ProxyDir, "admin-program.yaml"),
		[]byte("clusters:\n  home:\n    dir: '"+kc.Folder()+"'\n    ca: "+fp+"\n    proxy:\n      socket: '"+david.sock+"'\n      cluster: home\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errs, code := run(c.ctx, kvoadmCmd, "", "kvo", "get", "namespaces"); code != 0 || !strings.Contains(out, "payments") {
		t.Fatalf("kvoadm kvo: %d %s %s", code, out, errs)
	}
	if _, errs, code := run(c.ctx, kvoadmCmd, "", "reset", "hv1", "--yes"); code == 0 || !strings.Contains(errs, "over SSH through one") {
		t.Fatalf("reset: %d %s", code, errs)
	}
	for _, f := range []string{"admin.crt", "admin.key"} {
		if _, err := os.Stat(kc.File(f)); err == nil {
			t.Errorf("kvoadm wrote %s beside a proxy", f)
		}
	}
	if n := bob.sentCreds.Load() + david.sentCreds.Load(); n != 0 {
		t.Errorf("%d requests carried a credential to a proxy", n)
	}
}
