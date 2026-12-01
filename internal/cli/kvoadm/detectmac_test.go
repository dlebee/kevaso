package kvoadm

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// A Mac's detection lists tart, proposed (N13 in the wave test was the tester's own filter, not
// an empty list: this keeps it that way).
func TestMacDetectionListsTart(t *testing.T) {
	var out bytes.Buffer
	ch := DetectRuntimes(map[string]string{"os_id": "macos"})
	printDetection(&out, ch, DetectStorage(map[string]string{"os_id": "macos"}, Proposed(ch)))
	if !strings.Contains(out.String(), "✓ tart") || !strings.Contains(out.String(), "proposed") {
		t.Fatalf("a Mac's detection:\n%s", out.String())
	}
}

// kevasod's upload says how it goes (N5: minutes of silence on a slow uplink).
func TestUploadProgressSaysHowFar(t *testing.T) {
	var lines []string
	p := UploadProgress(func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) })
	p("kevasod", 31<<20, 62<<20)
	p("kevasod", 62<<20, 62<<20)
	if len(lines) != 2 || lines[0] != "uploading kevasod: 31.0 of 62.0 MB (50%)" || !strings.HasPrefix(lines[1], "uploaded kevasod (62.0 MB)") {
		t.Fatalf("progress lines: %q", lines)
	}
}
