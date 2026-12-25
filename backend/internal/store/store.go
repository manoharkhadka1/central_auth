// Package store owns the PostgreSQL connection pool, schema migrations and the
// sqlc-generated query layer (package dbgen).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"centralauth/db/migrations"
	"centralauth/internal/config"
	"centralauth/internal/store/dbgen"
)

// Store bundles the pool with the generated queries.
type Store struct {
	Pool *pgxpool.Pool
	Q    *dbgen.Queries
}

// Open connects and verifies the database is reachable, retrying for up to
// wait so a container that starts alongside Postgres does not crash-loop.
func Open(ctx context.Context, cfg config.Database, wait time.Duration, logger *slog.Logger) (*Store, error) {
	pcfg, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	pcfg.MaxConns = cfg.MaxConns
	pcfg.MinConns = cfg.MinConns
	pcfg.MaxConnLifetime = time.Hour
	pcfg.MaxConnIdleTime = 15 * time.Minute
	pcfg.HealthCheckPeriod = 30 * time.Second
	// Guard rails: no query may run longer than this, and an abandoned
	// transaction cannot hold locks (e.g. a migration's) indefinitely.
	pcfg.ConnConfig.RuntimeParams["statement_timeout"] = "30000"
	pcfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "60000"
	pcfg.ConnConfig.RuntimeParams["timezone"] = "UTC"

	pool, err := pgxpool.NewWithConfig(ctx, pcfg)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}

	deadline := time.Now().Add(wait)
	for attempt := 1; ; attempt++ {
		pingCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err = pool.Ping(pingCtx)
		cancel()
		if err == nil {
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			pool.Close()
			return nil, fmt.Errorf("database unreachable: %w", err)
		}
		logger.Warn("database not ready, retrying", "attempt", attempt, "error", err)
		select {
		case <-ctx.Done():
			pool.Close()
			return nil, ctx.Err()
		case <-time.After(min(time.Duration(attempt)*500*time.Millisecond, 3*time.Second)):
		}
	}
	return &Store{Pool: pool, Q: dbgen.New(pool)}, nil
}

func (s *Store) Close() { s.Pool.Close() }

// Ping checks connectivity with a short timeout (readiness probes).
func (s *Store) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return s.Pool.Ping(ctx)
}

// --- migrations ---

// newProvider builds a goose provider over the pool. The Postgres session
// locker takes an advisory lock for the duration of a run, so replicas that
// boot together apply migrations exactly once instead of racing.
func (s *Store) newProvider() (*goose.Provider, *sql.DB, error) {
	db := stdlib.OpenDBFromPool(s.Pool)
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	fsys, err := fs.Sub(migrations.FS, ".")
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	p, err := goose.NewProvider(goose.DialectPostgres, db, fsys, goose.WithSessionLocker(locker))
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	return p, db, nil
}

// MigrateUp applies every pending migration.
func (s *Store) MigrateUp(ctx context.Context, logger *slog.Logger) error {
	p, db, err := s.newProvider()
	if err != nil {
		return err
	}
	defer db.Close()
	results, err := p.Up(ctx)
	for _, r := range results {
		logger.Info("migration applied", "version", r.Source.Version, "file", r.Source.Path, "duration", r.Duration.String())
	}
	if err != nil {
		return fmt.Errorf("migrate up: %w", err)
	}
	if len(results) == 0 {
		logger.Info("database schema is up to date")
	}
	return nil
}

// MigrateDownTo rolls back to (and keeping) version. Destructive.
func (s *Store) MigrateDownTo(ctx context.Context, version int64, logger *slog.Logger) error {
	p, db, err := s.newProvider()
	if err != nil {
		return err
	}
	defer db.Close()
	results, err := p.DownTo(ctx, version)
	for _, r := range results {
		logger.Warn("migration rolled back", "version", r.Source.Version, "file", r.Source.Path)
	}
	return err
}

// MigrationStatus lists every known migration and whether it is applied.
func (s *Store) MigrationStatus(ctx context.Context) ([]*goose.MigrationStatus, error) {
	p, db, err := s.newProvider()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return p.Status(ctx)
}

// ErrSchemaBehind means the database has not had this binary's migrations applied.
var ErrSchemaBehind = errors.New("database schema is behind this binary")

// SchemaVersions returns the applied database version and the newest version
// embedded in this binary.
func (s *Store) SchemaVersions(ctx context.Context) (current, expected int64, err error) {
	p, db, err := s.newProvider()
	if err != nil {
		return 0, 0, err
	}
	defer db.Close()
	srcs := p.ListSources()
	if len(srcs) > 0 {
		expected = srcs[len(srcs)-1].Version
	}
	current, err = p.GetDBVersion(ctx)
	return current, expected, err
}

// CheckSchema returns ErrSchemaBehind unless every embedded migration is applied.
func (s *Store) CheckSchema(ctx context.Context) error {
	current, expected, err := s.SchemaVersions(ctx)
	if err != nil {
		return err
	}
	if current < expected {
		return fmt.Errorf("%w: database at %d, binary expects %d; run `authctl migrate up`", ErrSchemaBehind, current, expected)
	}
	return nil
}
