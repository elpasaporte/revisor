// Package audit is the `revisor audit` command.
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/carlmjohnson/versioninfo"
	"github.com/urfave/cli/v3"

	"github.com/elpasaporte/revisor/internal/domain/audit"
	"github.com/elpasaporte/revisor/internal/infra/config"
	"github.com/elpasaporte/revisor/internal/infra/gitlog"
	"github.com/elpasaporte/revisor/internal/infra/gopass"
	"github.com/elpasaporte/revisor/internal/infra/hibp"
	"github.com/elpasaporte/revisor/internal/infra/strength"
)

// Name is the command's name.
const Name = "audit"

const day = 24 * time.Hour

// Command returns `revisor audit`.
func Command() *cli.Command {
	defaults := config.Default()

	return &cli.Command{
		Name:      Name,
		Usage:     "check every entry of the store, or of one folder",
		ArgsUsage: "[folder]",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:        "config",
				Aliases:     []string{"c"},
				Usage:       "read settings from this TOML file",
				Value:       config.DefaultPath(),
				DefaultText: "$XDG_CONFIG_HOME/revisor/config.toml",
				Sources:     cli.EnvVars("REVISOR_CONFIG"),
			},
			&cli.BoolFlag{Name: "json", Usage: "print the report as JSON"},
			&cli.BoolFlag{Name: "offline", Usage: "skip the Have I Been Pwned lookup"},
			&cli.IntFlag{
				Name:  "max-age",
				Usage: "flag passwords unchanged for more than this many `DAYS`",
				Value: defaults.MaxAgeDays,
			},
			&cli.IntFlag{
				Name:  "weak-below",
				Usage: "flag passwords whose zxcvbn `SCORE` (0-4) is below this",
				Value: defaults.WeakBelow,
			},
			&cli.StringFlag{Name: "store", Usage: "the root store's `DIR`", DefaultText: "asks gopass"},
			&cli.StringFlag{Name: "gopass", Usage: "the gopass `BINARY`", Value: defaults.Gopass},
			&cli.BoolFlag{Name: "verbose", Aliases: []string{"v"}, Usage: "log each step to stderr"},
		},
		Action: run,
	}
}

func run(ctx context.Context, cmd *cli.Command) error {
	cfg, err := config.Load(cmd.String("config"), cmd.IsSet("config"))
	if err != nil {
		return fmt.Errorf("reading settings: %w", err)
	}

	override(cmd, &cfg)

	level := slog.LevelWarn
	if cmd.Bool("verbose") {
		level = slog.LevelDebug
	}

	logger := slog.New(slog.NewTextHandler(cmd.Root().ErrWriter, &slog.HandlerOptions{Level: level}))

	auditor, err := newAuditor(ctx, cfg, cmd.Args().First())
	if err != nil {
		return err
	}

	logger.DebugContext(ctx, "auditing", "folder", auditor.Options.Prefix, "offline", cfg.Offline)

	report, err := auditor.Run(ctx)
	if err != nil {
		return fmt.Errorf("auditing: %w", err)
	}

	logger.DebugContext(ctx, "done", "entries", report.Entries, "findings", len(report.Findings))

	if cmd.Bool("json") {
		encoder := json.NewEncoder(cmd.Root().Writer)
		encoder.SetIndent("", "  ")

		err = encoder.Encode(report)
		if err != nil {
			return fmt.Errorf("writing the report: %w", err)
		}

		return nil
	}

	return Table(cmd.Root().Writer, report)
}

// newAuditor wires the adapters the settings name. The store's directory, for
// its history, comes from gopass unless the settings give it.
func newAuditor(ctx context.Context, cfg config.Config, folder string) (*audit.Auditor, error) {
	store := gopass.New(gopass.Exec{Binary: cfg.Gopass})

	dir := cfg.Store
	if dir == "" {
		var err error

		dir, err = store.Path(ctx)
		if err != nil {
			return nil, fmt.Errorf("finding the store: %w", err)
		}
	}

	var ranges audit.Ranges
	if !cfg.Offline {
		ranges = &hibp.Client{
			BaseURL:   cfg.HIBP.URL,
			HTTP:      &http.Client{Timeout: cfg.HIBP.Timeout},
			UserAgent: "revisor/" + versioninfo.Short(),
		}
	}

	return &audit.Auditor{
		Store:   store,
		History: gitlog.History{Git: cfg.Git, Dir: dir},
		Scorer:  strength.Zxcvbn{},
		Ranges:  ranges,
		Options: audit.Options{
			Prefix:      folder,
			MaxAge:      time.Duration(cfg.MaxAgeDays) * day,
			WeakBelow:   cfg.WeakBelow,
			Concurrency: cfg.HIBP.Concurrency,
			Now:         time.Now(),
		},
	}, nil
}

// override applies the flags that were given on top of the loaded settings.
func override(cmd *cli.Command, cfg *config.Config) {
	if cmd.IsSet("offline") {
		cfg.Offline = cmd.Bool("offline")
	}

	if cmd.IsSet("max-age") {
		cfg.MaxAgeDays = cmd.Int("max-age")
	}

	if cmd.IsSet("weak-below") {
		cfg.WeakBelow = cmd.Int("weak-below")
	}

	if cmd.IsSet("store") {
		cfg.Store = cmd.String("store")
	}

	if cmd.IsSet("gopass") {
		cfg.Gopass = cmd.String("gopass")
	}
}
