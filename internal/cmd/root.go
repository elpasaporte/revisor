// Package cmd builds revisor's command tree.
package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"github.com/carlmjohnson/versioninfo"
	"github.com/urfave/cli/v3"

	"github.com/elpasaporte/revisor/internal/cmd/audit"
)

// Root returns the revisor command.
func Root() *cli.Command {
	return &cli.Command{
		Name:           "revisor",
		Usage:          "audit a gopass password store",
		Version:        versioninfo.Short(),
		DefaultCommand: audit.Name,
		Commands:       []*cli.Command{audit.Command()},
	}
}

// Execute runs revisor with the process arguments and exits non-zero on an
// error.
func Execute() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)

	err := Root().Run(ctx, os.Args)

	stop()

	if err != nil {
		fmt.Fprintln(os.Stderr, "revisor:", err)
		os.Exit(1)
	}
}
