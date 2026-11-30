package plugins

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/drivertest"
	"kevaso.com/core/sdk/ksi"
)

// offering serves the fake's KSI as provider old, at the versions given.
func offering(t *testing.T, sock string, versions ...string) {
	t.Helper()
	svc := ksi.ControllerService(drivertest.New())
	svc.Versions = versions
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = driver.Serve(ctx, sock, &driver.Side{Name: "old", Version: "0.1.0", Services: []driver.Service{svc}})
	}()
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(func() { cancel(); <-done })
}

type logs struct {
	mu    sync.Mutex
	lines []string
}

func (l *logs) logf(f string, a ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}

func (l *logs) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// Versions: a side says which versions of each interface it speaks (GetInfo); core picks the
// highest it speaks too, and refuses a side offering an interface at no version it speaks, saying
// so once (and to the side, in NotifyRegistrationStatus).
func TestSidesSpeakingNoVersionOfOursAreRefused(t *testing.T) {
	for _, tc := range []struct {
		versions []string
		ok       bool
	}{
		{[]string{"v2"}, false},
		{[]string{"v1", "v2"}, true},
		{[]string{driver.V1}, true},
	} {
		t.Run(strings.Join(tc.versions, ","), func(t *testing.T) {
			dir, _ := os.MkdirTemp("", "kps")
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			offering(t, filepath.Join(dir, "old", driver.ControllerSocket), tc.versions...)
			var l logs
			r := &Registry{Dir: dir, Log: l.logf}
			for range 3 {
				r.scan(context.Background(), dir)
			}
			p, _, found := r.Storage(drivertest.ClassBlock)
			if found != tc.ok {
				t.Fatalf("registered: %v, want %v (log: %s)", found, tc.ok, l.all())
			}
			if tc.ok {
				if p.Info.Interfaces[driver.KSI] != driver.V1 {
					t.Fatalf("picked %v", p.Info.Interfaces)
				}
				return
			}
			if got := l.all(); !strings.Contains(got, "which this kevasod doesn't speak") || strings.Count(got, "refused") != 1 {
				t.Errorf("log, want one refusal:\n%s", got)
			}
		})
	}
}
