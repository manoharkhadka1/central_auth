//go:build integration

// Package pgtest starts a throwaway PostgreSQL 18 for integration tests.
package pgtest

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"centralauth/internal/config"
	"centralauth/internal/store"
)

func Quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// Start returns a connected store. With migrate=true the schema is applied.
func Start(t *testing.T, migrate bool) *store.Store {
	t.Helper()
	ctx := context.Background()
	ctr, err := tcpostgres.Run(ctx, "postgres:18-alpine",
		tcpostgres.WithDatabase("centralauth"),
		tcpostgres.WithUsername("centralauth"),
		tcpostgres.WithPassword("test"),
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").
			WithOccurrence(2).WithStartupTimeout(60*time.Second)),
	)
	if err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(ctr) })

	dsn, err := ctr.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, config.Database{URL: dsn, MaxConns: 10, MinConns: 0}, 30*time.Second, Quiet())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if migrate {
		if err := st.MigrateUp(ctx, Quiet()); err != nil {
			t.Fatal(err)
		}
	}
	return st
}
