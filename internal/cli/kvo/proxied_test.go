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
		filepath.Join(dir, "config.d", "p.yaml"): "contexts:\n  work/home: { proxy: '" + sock + "', cluster: home }\n",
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
