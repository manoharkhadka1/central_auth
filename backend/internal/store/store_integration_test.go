//go:build integration

// Integration tests run against a real PostgreSQL in a throwaway container:
//
//	make test-integration     (or: go test -tags=integration ./...)
//
// They need Docker. They are behind a build tag rather than auto-skipping,
// so "the integration suite passed" can never secretly mean "it did not run".
package store_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"centralauth/internal/settings"
	"centralauth/internal/store"
	"centralauth/internal/store/dbgen"
	"centralauth/internal/testutil/pgtest"
)

func startPostgres(t *testing.T) *store.Store { return pgtest.Start(t, false) }

func quiet() *slog.Logger { return pgtest.Quiet() }

func TestMigrationsSettingsAndLocks(t *testing.T) {
	st := startPostgres(t)
	ctx := context.Background()

	if err := st.CheckSchema(ctx); err == nil {
		t.Fatal("fresh database should report schema behind")
	}
	if err := st.MigrateUp(ctx, quiet()); err != nil {
		t.Fatal(err)
	}
	if err := st.MigrateUp(ctx, quiet()); err != nil {
		t.Fatalf("second run must be a no-op: %v", err)
	}
	if err := st.CheckSchema(ctx); err != nil {
		t.Fatal(err)
	}

	t.Run("uuidv7 available", func(t *testing.T) {
		var v string
		if err := st.Pool.QueryRow(ctx, "SELECT uuidv7()::text").Scan(&v); err != nil {
			t.Fatal(err)
		}
		if v[14] != '7' {
			t.Fatalf("not a v7 uuid: %s", v)
		}
	})

	t.Run("seeded settings via service", func(t *testing.T) {
		svc := settings.New(st.Q, time.Second, quiet())
		if got := svc.ProductName(ctx); got != "Central Auth" {
			t.Fatalf("product = %q", got)
		}
		if got := svc.DefaultLocale(ctx); got != "ja" {
			t.Fatalf("locale = %q", got)
		}
	})

	t.Run("upsert maintains updated_at", func(t *testing.T) {
		before, err := st.Q.GetSetting(ctx, settings.KeyProductName)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
		after, err := st.Q.UpsertSetting(ctx, dbgen.UpsertSettingParams{Key: settings.KeyProductName, Value: json.RawMessage(`"Acme ID"`)})
		if err != nil {
			t.Fatal(err)
		}
		if !after.UpdatedAt.After(before.UpdatedAt) {
			t.Fatal("trigger did not bump updated_at")
		}
		if after.Description == "" {
			t.Fatal("upsert must not wipe the description")
		}
	})

	t.Run("setting key constraint", func(t *testing.T) {
		_, err := st.Q.UpsertSetting(ctx, dbgen.UpsertSettingParams{Key: "Bad Key!", Value: json.RawMessage(`1`)})
		if err == nil {
			t.Fatal("invalid key accepted")
		}
	})

	t.Run("advisory lock is exclusive", func(t *testing.T) {
		release, ok, err := st.TryLock(ctx, 42)
		if err != nil || !ok {
			t.Fatalf("first lock: ok=%v err=%v", ok, err)
		}
		if _, ok2, err := st.TryLock(ctx, 42); err != nil || ok2 {
			t.Fatalf("second lock should fail: ok=%v err=%v", ok2, err)
		}
		release()
		release2, ok3, err := st.TryLock(ctx, 42)
		if err != nil || !ok3 {
			t.Fatalf("lock after release: ok=%v err=%v", ok3, err)
		}
		release2()
	})

	t.Run("down and up again", func(t *testing.T) {
		if err := st.MigrateDownTo(ctx, 0, quiet()); err != nil {
			t.Fatal(err)
		}
		if err := st.MigrateUp(ctx, quiet()); err != nil {
			t.Fatal(err)
		}
	})
}
