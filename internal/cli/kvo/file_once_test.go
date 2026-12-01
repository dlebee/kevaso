package kvo

import (
	"strings"
	"testing"
)

// kvo reads one file: a second -f used to replace the first without a word, so
// `kvo apply -f a -f b` applied b alone. It is refused, saying what to do.
func TestASecondFileIsRefused(t *testing.T) {
	env := func(string) string { return "" }
	if o, err := parse([]string{"apply", "-f", "a.yaml"}, env); err != nil || o.file != "a.yaml" {
		t.Fatalf("one -f: %+v %v", o.file, err)
	}
	for _, args := range [][]string{{"apply", "-f", "a.yaml", "-f", "b.yaml"}, {"apply", "--filename=a.yaml", "-f", "-"}} {
		if _, err := parse(args, env); err == nil || !strings.Contains(err.Error(), "one -f per command") {
			t.Errorf("%v: %v", args, err)
		}
	}
}
