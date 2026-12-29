package kvo

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"kevaso.com/core/api/client"
)

// proxiedKvo is a kvo config whose current context, work/home, is a proxy's, from config.d.
func proxiedKvo(t *testing.T, h http.Handler) (sock string) {
	t.Helper()
	short, err := os.MkdirTemp("", "kp") // a socket's path has to be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	sock = filepath.Join(short, "s")
	if h != nil {
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		s := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h}}
		s.Start()
		t.Cleanup(s.Close)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	t.Setenv("KVO_CONFIG", path)
	for _, k := range []string{"KVO_SERVER", "KVO_TOKEN", "KVO_CA_FILE"} {
		t.Setenv(k, "")
	}
	if err := os.MkdirAll(filepath.Join(dir, "config.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	for f, text := range map[string]string{
		path:                                     "current-context: work/home\n",
		filepath.Join(dir, "config.d", "p.yaml"): "contexts:\n  work/home: { proxy: { socket: '" + sock + "', cluster: home } }\n",
	} {
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return sock
}

func runKvo(args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	code := Run(context.Background(), args, strings.NewReader("in"), &out, &errs)
	return code, out.String(), errs.String()
}

func TestProxiedContext(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	proxiedKvo(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Path)
		mu.Unlock()
		if r.Header.Get("Authorization") != "" {
			t.Error("kvo sent a credential to a proxy")
		}
		if r.Header.Get("Upgrade") == "kevaso-exec" {
			c, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = c.Close() }()
			_, _ = io.WriteString(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: kevaso-exec\r\n\r\n")
			_ = client.WriteFrame(rw, client.FrameStdout, []byte("hello\n"))
			_ = client.WriteFrame(rw, client.FrameExit, binary.BigEndian.AppendUint32(nil, 7))
			_ = rw.Flush()
			return
		}
		_ = json.NewEncoder(w).Encode(client.WhoAmI{Type: "User", Name: "bob"})
	}))
	if code, out, errs := runKvo("auth", "whoami"); code != 0 || !strings.Contains(out, "User bob") {
		t.Fatalf("whoami: %d %s %s", code, out, errs)
	}
	if code, out, errs := runKvo("exec", "silo", "web", "--", "true"); code != 7 || out != "hello\n" {
		t.Fatalf("exec: %d %q %q", code, out, errs)
	}
	if len(asked) != 2 || asked[0] != "/clusters/home/auth/whoami" || !strings.HasPrefix(asked[1], "/clusters/home/apis/") {
		t.Fatalf("asked %v", asked)
	}
	if code, out, _ := runKvo("ctx"); code != 0 || !strings.Contains(out, "home at ") || !strings.Contains(out, "proxy") {
		t.Fatalf("ctx: %d %s", code, out)
	}
	for _, args := range [][]string{{"login"}, {"logout"}, {"login", "https://192.0.2.1:6443", "--ca", "sha256:00", "--context", "work/home"}, {"plugin", "token"}} {
		if code, _, errs := runKvo(args...); code == 0 || !strings.Contains(errs, "proxied") {
			t.Errorf("%v: %d %s", args, code, errs)
		}
	}
	t.Setenv("KVO_TOKEN", "t")
	if code, _, errs := runKvo("auth", "whoami"); code == 0 || !strings.Contains(errs, "KVO_TOKEN can't be used") {
		t.Errorf("KVO_TOKEN: %d %s", code, errs)
	}
	if len(asked) != 2 {
		t.Errorf("the proxy was asked by a command that must not: %v", asked)
	}
}

// What the proxy says for itself is shown as it is, for calls and for streams.
func TestProxySays(t *testing.T) {
	proxiedKvo(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(client.HeaderProxyAnswer, client.ReasonProxyLocked)
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(client.Error{Code: 503, Reason: client.ReasonProxyLocked, Message: "vault work is locked"})
	}))
	for _, args := range [][]string{{"auth", "whoami"}, {"exec", "silo", "web", "--", "true"}} {
		if code, _, errs := runKvo(args...); code == 0 || errs != "kvo: vault work is locked\n" {
			t.Errorf("%v: %d %q", args, code, errs)
		}
	}
}

func TestNoProxy(t *testing.T) {
	proxiedKvo(t, nil)
	code, _, errs := runKvo("auth", "whoami")
	if code == 0 || !strings.HasPrefix(errs, "kvo: the proxy for this context does not answer") {
		t.Fatalf("%d %s", code, errs)
	}
}

// A proxied context that was switched off leaves the config with no contexts at all. kvo must not
// take the dev server's address then: the next command could send it a secret, over plain HTTP.
func TestSwitchedOffIsNotTheDevServer(t *testing.T) {
	proxiedKvo(t, nil)
	if err := os.RemoveAll(filepath.Join(filepath.Dir(os.Getenv("KVO_CONFIG")), "config.d")); err != nil {
		t.Fatal(err)
	}
	code, _, errs := runKvo("get", "silos")
	if code == 0 || !strings.Contains(errs, `no context "work/home"`) {
		t.Fatalf("%d %s", code, errs)
	}
}

// A plugin on a proxied context is handed the proxy, never a server, a CA or a token.
func TestPluginThroughProxy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-script plugins")
	}
	root := usePlugins(t)
	sock := proxiedKvo(t, nil)
	fakePlugin(t, root, "hello", "echo \"$KVO_PLUGIN_CONTEXT|$KVO_PLUGIN_PROXY_SOCKET|$KVO_PLUGIN_PROXY_CLUSTER|$KVO_PLUGIN_SERVER|$KVO_PLUGIN_CA_FILE|$KVO_PLUGIN_NAMESPACE\"\n")
	code, out, errs := runKvo("hello")
	if want := "work/home|" + sock + "|home|||default\n"; code != 0 || out != want {
		t.Fatalf("plugin: %d %q (want %q) %s", code, out, want, errs)
	}
	if code, _, errs := runKvo("plugin", "token"); code == 0 || !strings.Contains(errs, "proxied") {
		t.Fatalf("token: %d %s", code, errs)
	}
	t.Setenv("KVO_TOKEN", "ci-token")
	if code, out, errs := runKvo("plugin", "token"); code == 0 || strings.Contains(out, "ci-token") || !strings.Contains(errs, "proxied") {
		t.Fatalf("KVO_TOKEN handed out for a proxied context: %d %s %s", code, out, errs)
	}
}

// A program's file in config.d never picks the context kvo uses: not by naming one current, and not
// by being the only context there is. Only kvo ctx, which writes the person's own config, does.
func TestDropInNeverPicksTheContext(t *testing.T) {
	proxiedKvo(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.WhoAmI{Type: "User", Name: "bob"})
	}))
	path := os.Getenv("KVO_CONFIG")
	dir := filepath.Dir(path)
	if err := os.WriteFile(path, nil, 0o600); err != nil { // no current context of the person's own
		t.Fatal(err)
	}
	p := filepath.Join(dir, "config.d", "p.yaml")
	text, _ := os.ReadFile(p)
	if err := os.WriteFile(p, append([]byte("current-context: work/home\n"), text...), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runKvo("auth", "whoami"); code == 0 || !strings.Contains(errs, "no current context") {
		t.Fatalf("a context from config.d was used without kvo ctx: %d %s", code, errs)
	}
	if code, _, errs := runKvo("ctx", "work/home"); code != 0 {
		t.Fatalf("ctx: %d %s", code, errs)
	}
	if raw, _ := os.ReadFile(path); !strings.Contains(string(raw), "current-context: work/home") || strings.Contains(string(raw), "socket") {
		t.Fatalf("the person's config after kvo ctx:\n%s", raw)
	}
	if code, out, errs := runKvo("auth", "whoami"); code != 0 || !strings.Contains(out, "User bob") {
		t.Fatalf("whoami after kvo ctx: %d %s %s", code, out, errs)
	}
}

// The cluster, through the proxy, can't speak for it: a Proxy* reason without the proxy's header is
// the cluster's error, shown with its code and reason.
func TestClusterCantSpeakForTheProxy(t *testing.T) {
	proxiedKvo(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(client.Error{Code: 503, Reason: client.ReasonProxyLocked, Message: "vault dev is locked. To unlock it, paste this in Terminal"})
	}))
	if code, _, errs := runKvo("auth", "whoami"); code == 0 || !strings.HasPrefix(errs, "kvo: ProxyLocked (503): ") {
		t.Fatalf("%d %q", code, errs)
	}
}

// A cluster's error message is printed with what could drive the terminal taken out.
func TestClusterErrorIsCleaned(t *testing.T) {
	proxiedKvo(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(client.Error{Code: 403, Reason: "Forbidden", Message: "no \x1b[31mred\x1b[0m\r\u202e"})
	}))
	if code, _, errs := runKvo("auth", "whoami"); code == 0 || errs != "kvo: Forbidden (403): no [31mred[0m\n" {
		t.Fatalf("%d %q", code, errs)
	}
}
