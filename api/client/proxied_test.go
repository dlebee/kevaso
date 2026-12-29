package client

import (
	"io"
	"net"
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
