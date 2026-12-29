package kvoadm

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// serveAgent runs an ssh-agent holding keys on a fresh socket and points SSH_AUTH_SOCK at it.
func serveAgent(t *testing.T, keys ...ed25519.PrivateKey) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ag") // short: a socket path has a length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	ring := agent.NewKeyring()
	for _, k := range keys {
		if err := ring.Add(agent.AddedKey{PrivateKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _ = agent.ServeAgent(ring, c); _ = c.Close() }()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sock)
}

func pubLine(t *testing.T, k ed25519.PrivateKey) []byte {
	t.Helper()
	pk, err := ssh.NewPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(pk)
}

// A .pub as --ssh-key logs in with the private key only the ssh-agent holds, and only that key.
func TestLoadKeyFromAgentByPublicKey(t *testing.T) {
	_, mine, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	serveAgent(t, other, mine)

	s, err := loadKey("id.pub", pubLine(t, mine), strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ssh.NewPublicKey(mine.Public())
	if string(s.PublicKey().Marshal()) != string(want.Marshal()) {
		t.Fatal("the agent signed with another key")
	}
	sig, err := s.Sign(rand.Reader, []byte("x"))
	if err != nil || want.Verify([]byte("x"), sig) != nil {
		t.Fatalf("signing through the agent: %v", err)
	}

	_, absent, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := loadKey("id.pub", pubLine(t, absent), strings.NewReader(""), io.Discard); err == nil || !strings.Contains(err.Error(), "doesn't hold its private key") {
		t.Fatalf("a key the agent doesn't hold: %v", err)
	}
	t.Setenv("SSH_AUTH_SOCK", "")
	if _, err := loadKey("id.pub", pubLine(t, mine), strings.NewReader(""), io.Discard); err == nil || !strings.Contains(err.Error(), "no ssh-agent is running") {
		t.Fatalf("no agent: %v", err)
	}
}

// The admin key recorded for a .pub is that key, not a "<path>.pub.pub" that isn't there.
func TestPublicKeyOfPublicKeyFile(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	p := filepath.Join(t.TempDir(), "vault.pub")
	if err := os.WriteFile(p, pubLine(t, k), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, want := publicKeyOf(p), strings.TrimSpace(string(pubLine(t, k))); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
