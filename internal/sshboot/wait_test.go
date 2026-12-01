package sshboot

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fastBackoff makes retry's pauses short for a test.
func fastBackoff(t *testing.T) {
	was := backoff
	backoff = []time.Duration{time.Millisecond, 2 * time.Millisecond, 4 * time.Millisecond}
	t.Cleanup(func() { backoff = was })
}

type waits struct {
	mu      sync.Mutex
	reasons []string
}

func (w *waits) add(r string) { w.mu.Lock(); w.reasons = append(w.reasons, r); w.mu.Unlock() }
func (w *waits) all() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.reasons...)
}

// A machine whose sshd drops or resets the first connections (restarting during cloud-init) is
// tried again until it answers, for the host-key probe and the login alike: the password is read
// once, and the wait is said once (then about every WaitingEvery), with why.
func TestConnectWaitsForAnSSHThatDropsTheFirstConnections(t *testing.T) {
	fastBackoff(t)
	hk := newSigner(t)
	for _, rst := range []bool{false, true} {
		for _, pinned := range []bool{true, false} {
			h := startFakeHost(t, hk)
			h.rst = rst
			h.drop.Store(3)
			policy := HostKeyPolicy{Pin: ssh.FingerprintSHA256(hk.PublicKey())}
			if !pinned {
				policy = HostKeyPolicy{Confirm: func(string, string) bool { return true }}
			}
			var asked atomic.Int32
			var w waits
			c, err := Connect(ctxT(t), Target{Addr: h.addr, Waiting: w.add}, policy, Auth{Password: countingPassword(&asked)})
			if err != nil {
				t.Fatalf("rst=%v pinned=%v: %v", rst, pinned, err)
			}
			_ = c.Close()
			why := w.all()
			if asked.Load() != 1 || len(why) != 1 || why[0] == "" || h.accepted.Load() < 4 {
				t.Fatalf("rst=%v pinned=%v: password read %d, waits said %q, %d connections", rst, pinned, asked.Load(), why, h.accepted.Load())
			}
		}
	}
}

// A connection cut after the password was sent is tried again with the password already read:
// it's never asked twice.
func TestAPasswordIsNeverAskedTwice(t *testing.T) {
	fastBackoff(t)
	hk := newSigner(t)
	h := startFakeHost(t, hk)
	h.cutAtPassword.Store(1)
	var asked atomic.Int32
	c, err := Connect(ctxT(t), Target{Addr: h.addr}, HostKeyPolicy{Pin: ssh.FingerprintSHA256(hk.PublicKey())}, Auth{Password: countingPassword(&asked)})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	_, _, auth := h.seen()
	if asked.Load() != 1 || len(auth) != 2 {
		t.Fatalf("password read %d times, server saw %v: want it read once and sent on both connections", asked.Load(), auth)
	}
}

// A refused login and an untrusted host key are final at once: one connection, no wait.
func TestALoginRefusedOrAKeyNotTrustedIsNotTriedAgain(t *testing.T) {
	fastBackoff(t)
	hk := newSigner(t)
	for name, c := range map[string]struct {
		policy HostKeyPolicy
		pw     string
		want   string
	}{
		"wrong password": {HostKeyPolicy{Pin: ssh.FingerprintSHA256(hk.PublicKey())}, "not-it", "unable to authenticate"},
		"wrong host key": {HostKeyPolicy{Pin: "SHA256:not-the-key"}, rootPassword, "host key not trusted"},
		"key declined":   {HostKeyPolicy{Confirm: func(string, string) bool { return false }}, rootPassword, "not confirmed"},
	} {
		h := startFakeHost(t, hk)
		var w waits
		pw := c.pw
		_, err := Connect(ctxT(t), Target{Addr: h.addr, Waiting: w.add}, c.policy, Auth{Password: func() (string, error) { return pw, nil }})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v, want %q", name, err, c.want)
		}
		if n := h.accepted.Load(); n != 1 || len(w.all()) != 0 {
			t.Fatalf("%s: %d connections, waits %q: want one, no wait", name, n, w.all())
		}
	}
}

// Wait bounds the waiting (negative: one attempt): a machine that keeps dropping fails with why.
func TestTheWaitIsBounded(t *testing.T) {
	hk := newSigner(t)
	pin := HostKeyPolicy{Pin: ssh.FingerprintSHA256(hk.PublicKey())}
	h := startFakeHost(t, hk)
	h.drop.Store(1000)
	if _, err := Connect(ctxT(t), Target{Addr: h.addr, Wait: -1}, pin, Auth{Password: func() (string, error) { return rootPassword, nil }}); err == nil || h.accepted.Load() != 1 {
		t.Fatalf("Wait -1: %v after %d connections, want one failed attempt", err, h.accepted.Load())
	}
	fastBackoff(t)
	h2 := startFakeHost(t, hk)
	h2.drop.Store(1000)
	start := time.Now()
	_, err := Connect(ctxT(t), Target{Addr: h2.addr, Wait: 200 * time.Millisecond}, pin, Auth{Password: func() (string, error) { return rootPassword, nil }})
	if err == nil || time.Since(start) > 2*time.Second || h2.accepted.Load() < 2 {
		t.Fatalf("Wait 200ms: %v after %v and %d connections", err, time.Since(start), h2.accepted.Load())
	}
}
