//go:build e2e || metal

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"

	"kevaso.com/core/internal/cli/kvoadm"
)

// systemInstall is the first machine of a cluster the way a person sets it up: kvoadm init makes
// the cluster folder and records the SSH key (it touches no machine), then kvoadm system install
// --host installs the machine with no --ssh-key, the folder's being the one it logs in with.
//
// args are the machine first, then its flags. The --ssh-key and --cluster among them go to kvoadm
// init. Without a --cluster (a restore: the folder is the one the cluster already has), init is
// left out and args are passed as they are. It returns kvoadm system install's arguments.
func systemInstall(args ...string) []string {
	out := append([]string{"system", "install", "--host"}, args...)
	ci := slices.Index(out, "--cluster")
	ki := slices.Index(out, "--ssh-key")
	if ci < 0 || ki < 0 || ci+1 >= len(out) || ki+1 >= len(out) {
		return out
	}
	var so, se bytes.Buffer
	if code := kvoadm.Run(context.Background(), []string{"init", "--ssh-key", out[ki+1], "--cluster", out[ci+1]}, strings.NewReader(""), &so, &se); code != 0 {
		panic(fmt.Sprintf("kvoadm init: exit %d: %s%s", code, so.String(), se.String()))
	}
	return slices.Delete(out, ki, ki+2)
}
