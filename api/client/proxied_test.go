package client

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A read that waits longer than one of wakingConn's turns still gets what comes, and the end.
func TestWakingConn(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	go func() {
		time.Sleep(1200 * time.Millisecond)
		_, _ = b.Write([]byte("late"))
		_ = b.Close()
	}()
	got, err := io.ReadAll(wakingConn{a})
	if err != nil || string(got) != "late" {
		t.Fatalf("%q %v", got, err)
	}
}

// Only an answer with the header is the proxy's own; its message is printed cleaned, whatever the
// reason. The same reason from the cluster (no header) is the cluster's.
func TestProxyAnswers(t *testing.T) {
	dir, err := os.MkdirTemp("", "kp") // a socket's path has to be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	s := &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reason, header := r.URL.Query().Get("reason"), r.URL.Query().Get("header")
		if header == "1" {
			header = reason
		}
		if header != "" {
			w.Header().Set(HeaderProxyAnswer, header)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(Error{Code: 503, Reason: reason, Message: "vault \x1b[31mwork\x1b[0m is locked\r\n\u202e"})
	})}}
	s.Start()
	t.Cleanup(s.Close)
	c := NewProxied(sock, "home")
	for _, tc := range []struct {
		query, reason, text string
	}{
		{"reason=ProxyLocked&header=1", ReasonProxyLocked, "vault [31mwork[0m is locked"},
		{"reason=ProxyFuture&header=1", "ProxyFuture", "vault [31mwork[0m is locked"},
		{"reason=ProxyLocked", "", "ProxyLocked (503): "},                 // a cluster posing as the proxy
		{"reason=ProxyLocked&header=ProxyOff", "", "ProxyLocked (503): "}, // the header names another reason
	} {
		err := c.Call(t.Context(), http.MethodGet, "/x?"+tc.query, nil, nil)
		if ProxyReason(err) != tc.reason || !strings.HasPrefix(err.Error(), tc.text) {
			t.Errorf("%s: reason %q, %q", tc.query, ProxyReason(err), err)
		}
		if tc.reason != "" && strings.ContainsAny(err.Error(), "\x1b\r\n\u202e") {
			t.Errorf("%s: not cleaned: %q", tc.query, err)
		}
	}
	// Nothing on the socket: the client says so itself, as the proxy's.
	err = NewProxied(filepath.Join(dir, "none"), "home").Call(t.Context(), http.MethodGet, "/x", nil, nil)
	if ProxyReason(err) != ReasonProxyNotRunning {
		t.Fatalf("no proxy: %v", err)
	}
	// A client that is not proxied never takes the header from a server.
	e := &Error{}
	(&Client{}).markProxy(&http.Response{Header: http.Header{HeaderProxyAnswer: {"ProxyOff"}}}, e)
	if e.proxy {
		t.Fatal("a cluster's answer was taken for a proxy's")
	}
}
