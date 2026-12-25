// Command authctl is the operator CLI.
//
// Safety rules, which every command added here must follow:
//   - Read-only commands just run.
//   - Destructive commands require --confirm, and in production additionally
//     --i-know-this-is-prod. There is no command that silently wipes data.
//   - The target is always printed (host/db, never the password) before acting.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"text/tabwriter"
	"time"

	"centralauth/internal/config"
	"centralauth/internal/logging"
	"centralauth/internal/store"
	"centralauth/internal/version"
)

const usage = `usage: authctl <command> [flags]

commands:
  migrate up                   apply all pending migrations
  migrate status               list migrations and whether each is applied
  migrate down-to <version>    roll back to <version> (destructive; needs --confirm)
  apps ...                     register and manage OIDC applications (authctl apps for help)
  keys list | keys rotate      inspect / rotate token signing keys
  version                      print build information
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch args[0] {
	case "migrate":
		return migrate(args[1:])
	case "apps", "keys":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if args[0] == "apps" {
			return apps(ctx, args[1:])
		}
		return keys(ctx, args[1:])
	case "version":
		b, _ := json.MarshalIndent(version.Get(), "", "  ")
		fmt.Println(string(b))
		return nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
}

type guard struct {
	confirm bool
	prodOK  bool
}

func (g *guard) bind(fs *flag.FlagSet) {
	fs.BoolVar(&g.confirm, "confirm", false, "required for destructive operations")
	fs.BoolVar(&g.prodOK, "i-know-this-is-prod", false, "additionally required for destructive operations in production")
}

func (g *guard) check(cfg *config.Config, action string) error {
	if !g.confirm {
		return fmt.Errorf("%s is destructive; re-run with --confirm", action)
	}
	if cfg.IsProduction() && !g.prodOK {
		return fmt.Errorf("refusing to %s in production without --i-know-this-is-prod", action)
	}
	return nil
}

func migrate(args []string) error {
	if len(args) == 0 {
		return errors.New("migrate: expected up, status or down-to")
	}
	sub := args[0]
	fs := flag.NewFlagSet("migrate "+sub, flag.ContinueOnError)
	var g guard
	g.bind(fs)
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger := logging.New("text", cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	fmt.Fprintf(os.Stderr, "target: %s (env=%s)\n", redact(cfg.Database.URL), cfg.Env)
	st, err := store.Open(ctx, cfg.Database, 60*time.Second, logger)
	if err != nil {
		return err
	}
	defer st.Close()

	switch sub {
	case "up":
		return st.MigrateUp(ctx, logger)
	case "status":
		rows, err := st.MigrationStatus(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "VERSION\tSTATE\tAPPLIED AT\tFILE")
		for _, r := range rows {
			applied := ""
			if !r.AppliedAt.IsZero() {
				applied = r.AppliedAt.UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", r.Source.Version, r.State, applied, r.Source.Path)
		}
		return tw.Flush()
	case "down-to":
		if fs.NArg() != 1 {
			return errors.New("migrate down-to: expected exactly one <version>")
		}
		v, err := strconv.ParseInt(fs.Arg(0), 10, 64)
		if err != nil || v < 0 {
			return fmt.Errorf("migrate down-to: %q is not a version number", fs.Arg(0))
		}
		if err := g.check(cfg, fmt.Sprintf("roll the schema back to version %d", v)); err != nil {
			return err
		}
		return st.MigrateDownTo(ctx, v, logger)
	}
	return fmt.Errorf("migrate: unknown subcommand %q", sub)
}

// redact prints a DSN without its password.
func redact(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return "(unparseable database url)"
	}
	if u.User != nil {
		u.User = url.User(u.User.Username())
	}
	u.RawQuery = ""
	return u.String()
}
