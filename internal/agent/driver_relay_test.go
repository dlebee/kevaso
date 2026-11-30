package agent

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/sdk/driver"
)

// The leader's stream to a provider reaches that provider's controller socket, with what followed
// the header; a name that could leave the providers' folder reaches nothing.
func TestTheRelayReachesOnlyAControllerSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "kvr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.MkdirAll(filepath.Join(dir, "acme"), 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(dir, "acme", driver.ControllerSocket))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	got := make(chan string, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			b := make([]byte, 5)
			_, _ = io.ReadFull(c, b)
			got <- string(b)
			_ = c.Close()
		}
	}()
	a := &Agent{ProvidersDir: dir}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Each of these, joined as a path, is acme's socket too: only the name check stops them.
	for _, bad := range []string{"acme/../acme", "./acme", "acme/"} {
		x, y := net.Pipe()
		done := make(chan struct{})
		go func() { a.spliceDriver(ctx, x, bufio.NewReader(strings.NewReader("hello")), bad); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("%q reached something", bad)
		}
		_ = y.Close()
		select {
		case s := <-got:
			t.Fatalf("%q reached the socket (%q)", bad, s)
		case <-time.After(100 * time.Millisecond):
		}
	}
	x, y := net.Pipe()
	go a.spliceDriver(ctx, x, bufio.NewReader(strings.NewReader("hello")), "acme")
	select {
	case s := <-got:
		if s != "hello" {
			t.Fatalf("the side got %q", s)
		}
	case <-ctx.Done():
		t.Fatal("never reached the controller socket")
	}
	_ = y.Close()
}
