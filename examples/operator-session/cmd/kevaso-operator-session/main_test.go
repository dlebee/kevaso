package main

import (
	"os"
	"strings"
	"testing"
)

// Outside a silo with a service account the program stops, saying why (it once said nothing and
// exited 0).
func TestWithoutAnIdentityItSaysSo(t *testing.T) {
	if _, err := os.Stat("/run/kevaso/serviceaccount/server"); err == nil {
		t.Skip("this machine has a silo identity")
	}
	err := run()
	if err == nil || !strings.Contains(err.Error(), "spec.serviceAccount") {
		t.Fatalf("run: %v", err)
	}
}
