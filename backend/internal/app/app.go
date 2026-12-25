// Package app wires configuration, storage and HTTP servers into the two
// process modes: `serve` (HTTP) and `worker` (background jobs).
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"centralauth/internal/api"
	"centralauth/internal/config"
	"centralauth/internal/jobs"
	"centralauth/internal/observability"
	"centralauth/internal/store"
	"centralauth/internal/version"
	"centralauth/internal/web"
)

const (
	dbWait     = 60 * time.Second
	schemaWait = 2 * time.Minute
)

func logStartup(logger *slog.Logger, mode string, cfg *config.Config) {
	vi := version.Get()
	logger.Info("starting centralauth",
		"mode", mode, "env", cfg.Env, "version", vi.Version, "commit", vi.Commit,
		"public_url", cfg.PublicURL.String(), "admin_url", cfg.AdminURL.String())
	if cfg.EphemeralSecrets {
		logger.Warn("AUTH_KEK and/or AUTH_PASSWORD_PEPPER are unset; using random per-process values. " +
			"Anything encrypted or password-hashed will be unusable after a restart. Run `make secrets` to create persistent ones.")
	}
	if len(cfg.TrustedProxies) == 0 {
		logger.Warn("AUTH_TRUSTED_PROXIES is empty: X-Forwarded-For is ignored and every request appears to come from the proxy's IP, " +
			"which weakens per-IP rate limiting and audit records")
	}
}

// Serve runs the public, admin and internal HTTP servers until ctx is done.
func Serve(ctx context.Context, cfg *config.Config, logger *slog.Logger) error {
	logStartup(logger, "serve", cfg)

	st, err := store.Open(ctx, cfg.Database, dbWait, logger)
	if err != nil {
		return err
	}
	defer st.Close()

	if cfg.MigrateOnStart {
		if err := st.MigrateUp(ctx, logger); err != nil {
			return err
		}
	} else if err := st.CheckSchema(ctx); err != nil {
		return err
	}

	svc, err := buildServices(cfg, st, logger)
	if err != nil {
		return err
	}
	// Signing keys must exist before the first token; safe across replicas.
	if err := svc.keys.Ensure(ctx); err != nil {
		return fmt.Errorf("signing keys: %w", err)
	}
	metrics := observability.NewMetrics()

	d := routerDeps{
		cfg:     cfg,
		logger:  logger,
		metrics: metrics,
		public:  &api.Public{Settings: svc.settings, Identity: svc.identity, Flows: svc.flows, Sessions: svc.sessions, OIDC: svc.oidc, MFA: svc.mfa},
		admin:   &api.Admin{Config: cfg, Settings: svc.settings},
		oidc:    svc.oidc.Handler(),
	}
	publicDeps, adminDeps := d, d
	publicDeps.spa = web.Portal()
	adminDeps.spa = web.Console()

	servers := []*namedServer{
		newServer("public", cfg.PublicAddr, newPublicRouter(publicDeps)),
		newServer("admin", cfg.AdminAddr, newAdminRouter(adminDeps)),
		newServer("internal", cfg.InternalAddr, newInternalRouter(metrics,
			observability.Check{Name: "database", Fn: st.Ping},
			observability.Check{Name: "schema", Fn: st.CheckSchema},
		)),
	}
	return runServers(ctx, logger, cfg.ShutdownTimeout, servers...)
}

// Worker runs background jobs until ctx is done.
func Worker(ctx context.Context, cfg *config.Config, logger *slog.Logger) error {
	logStartup(logger, "worker", cfg)

	st, err := store.Open(ctx, cfg.Database, dbWait, logger)
	if err != nil {
		return err
	}
	defer st.Close()

	// The worker never migrates; it waits for whoever does (authd serve in
	// development, the one-shot migrate service in production).
	if err := waitForSchema(ctx, st, logger); err != nil {
		return err
	}

	svc, err := buildServices(cfg, st, logger)
	if err != nil {
		return err
	}
	metrics := observability.NewMetrics()
	runner := jobs.NewRunner(st, logger, metrics.Registry)
	registerJobs(runner, cfg, st, svc, logger)

	internal := newServer("internal", cfg.InternalAddr, newInternalRouter(metrics,
		observability.Check{Name: "database", Fn: st.Ping},
	))

	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error { return runServers(gctx, logger, cfg.ShutdownTimeout, internal) })
	g.Go(func() error { runner.Run(gctx); return nil })
	return g.Wait()
}

func waitForSchema(ctx context.Context, st *store.Store, logger *slog.Logger) error {
	deadline := time.Now().Add(schemaWait)
	for {
		err := st.CheckSchema(ctx)
		if err == nil {
			return nil
		}
		if !errors.Is(err, store.ErrSchemaBehind) && !isMissingVersionTable(err) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("gave up waiting for migrations: %w", err)
		}
		logger.Info("waiting for database migrations", "detail", err.Error())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// isMissingVersionTable covers a brand-new database where goose has not yet
// created its bookkeeping table.
func isMissingVersionTable(err error) bool {
	return err != nil && strings.Contains(err.Error(), "does not exist")
}

// --- server lifecycle ---

type namedServer struct {
	name string
	srv  *http.Server
}

func newServer(name, addr string, h http.Handler) *namedServer {
	return &namedServer{name: name, srv: &http.Server{
		Addr:    addr,
		Handler: h,
		// Slowloris defence and bounded resource use per connection.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}}
}

// runServers starts every server and, when ctx is cancelled (SIGTERM), drains
// them gracefully within timeout. If any server fails to start, all stop.
func runServers(ctx context.Context, logger *slog.Logger, timeout time.Duration, servers ...*namedServer) error {
	g, gctx := errgroup.WithContext(ctx)
	for _, s := range servers {
		ln, err := net.Listen("tcp", s.srv.Addr)
		if err != nil {
			return fmt.Errorf("%s server: listen %s: %w", s.name, s.srv.Addr, err)
		}
		logger.Info("listening", "server", s.name, "addr", ln.Addr().String())
		g.Go(func() error {
			if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("%s server: %w", s.name, err)
			}
			return nil
		})
	}
	g.Go(func() error {
		<-gctx.Done()
		logger.Info("shutting down, draining connections", "timeout", timeout.String())
		sctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		var errs []error
		for _, s := range servers {
			if err := s.srv.Shutdown(sctx); err != nil {
				errs = append(errs, fmt.Errorf("%s shutdown: %w", s.name, err))
			}
		}
		return errors.Join(errs...)
	})
	return g.Wait()
}
