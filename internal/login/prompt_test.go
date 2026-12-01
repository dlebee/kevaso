package login

import (
	"strings"
	"testing"
)

// kvo login --no-browser said "Opening your browser to sign in" and opened nothing.
func TestNoBrowserPromptOpensNothing(t *testing.T) {
	if p := signInPrompt("http://127.0.0.1:1/x", true); strings.Contains(p, "Opening your browser") || !strings.Contains(p, "http://127.0.0.1:1/x") {
		t.Errorf("--no-browser: %q", p)
	}
	if p := signInPrompt("http://127.0.0.1:1/x", false); !strings.Contains(p, "Opening your browser") {
		t.Errorf("with a browser: %q", p)
	}
}
