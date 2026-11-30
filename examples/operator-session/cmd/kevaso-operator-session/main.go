// Command kevaso-operator-session is the example operator's controller program. It runs in the
// silos of the operator's SiloSet (operator.yaml), as their service account.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"kevaso.com/core/examples/operator-session/session"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := session.Main(ctx)
	stop()
	if err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, "kevaso-operator-session:", err)
		os.Exit(1)
	}
}
