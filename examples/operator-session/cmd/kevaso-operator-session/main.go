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
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "kevaso-operator-session:", err)
		os.Exit(1)
	}
}

// run is the program until SIGTERM: an error it stops on is the program's, but not one that only
// says it was told to stop.
func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := session.Main(ctx); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}
