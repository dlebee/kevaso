package agent

import (
	"bufio"
	"context"
	"io"
	"net"
	"path/filepath"
	"regexp"

	"kevaso.com/core/sdk/driver"
)

var relayProvider = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

// spliceDriver joins a tunnel stream to provider's controller side on this host (its socket in
// driver.Dir), so the leader registers and calls a side placed on workers as if it were local. Only
// a controller side: nothing reaches a node side, or anything else, this way.
func (a *Agent) spliceDriver(ctx context.Context, st net.Conn, br *bufio.Reader, provider string) {
	if !relayProvider.MatchString(provider) {
		return
	}
	dir := a.ProvidersDir
	if dir == "" {
		dir = driver.Dir
	}
	var d net.Dialer
	side, err := d.DialContext(ctx, "unix", filepath.Join(dir, provider, driver.ControllerSocket))
	if err != nil {
		return // the leader's gRPC sees the stream close, and tries again
	}
	defer func() { _ = side.Close() }()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(side, br); done <- struct{}{} }() // br: what came after the header too
	go func() { _, _ = io.Copy(st, side); done <- struct{}{} }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
