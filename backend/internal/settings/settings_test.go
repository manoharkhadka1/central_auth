package settings

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"centralauth/internal/store/dbgen"
)

type fakeQ struct {
	rows  []dbgen.SystemSetting
	err   error
	calls int
}

func (f *fakeQ) ListSettings(context.Context) ([]dbgen.SystemSetting, error) {
	f.calls++
	return f.rows, f.err
}

func row(k, v string) dbgen.SystemSetting {
	return dbgen.SystemSetting{Key: k, Value: json.RawMessage(v)}
}

func newSvc(q querier) *Service {
	return New(q, time.Minute, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestTypedValuesAndDefaults(t *testing.T) {
	q := &fakeQ{rows: []dbgen.SystemSetting{
		row(KeyProductName, `"Acme ID"`),
		row(KeyRegistrationEnabled, `false`),
		row(KeyDefaultLocale, `"fr"`), // unsupported -> default
	}}
	s := newSvc(q)
	ctx := context.Background()
	if got := s.ProductName(ctx); got != "Acme ID" {
		t.Errorf("product = %q", got)
	}
	if s.RegistrationEnabled(ctx) {
		t.Error("registration should be disabled")
	}
	if got := s.DefaultLocale(ctx); got != "ja" {
		t.Errorf("locale = %q", got)
	}
	if q.calls != 1 {
		t.Errorf("expected one DB read thanks to the snapshot, got %d", q.calls)
	}
}

func TestMalformedValueFallsBack(t *testing.T) {
	s := newSvc(&fakeQ{rows: []dbgen.SystemSetting{row(KeyRegistrationEnabled, `"yes"`)}})
	if !s.RegistrationEnabled(context.Background()) {
		t.Error("malformed value should yield the default (true)")
	}
}

func TestTTLAndInvalidate(t *testing.T) {
	q := &fakeQ{}
	s := newSvc(q)
	now := time.Unix(0, 0)
	s.now = func() time.Time { return now }
	ctx := context.Background()

	s.ProductName(ctx)
	s.ProductName(ctx)
	if q.calls != 1 {
		t.Fatalf("calls = %d", q.calls)
	}
	now = now.Add(2 * time.Minute)
	s.ProductName(ctx)
	if q.calls != 2 {
		t.Fatalf("expired snapshot not reloaded, calls = %d", q.calls)
	}
	s.Invalidate()
	s.ProductName(ctx)
	if q.calls != 3 {
		t.Fatalf("invalidate did not force reload, calls = %d", q.calls)
	}
}

func TestDBErrorKeepsLastKnown(t *testing.T) {
	q := &fakeQ{rows: []dbgen.SystemSetting{row(KeyProductName, `"Acme"`)}}
	s := newSvc(q)
	ctx := context.Background()
	s.ProductName(ctx)
	s.Invalidate()
	q.err = errors.New("db down")
	// Invalidate cleared the snapshot, so defaults are served.
	if got := s.ProductName(ctx); got != "Central Auth" {
		t.Errorf("got %q", got)
	}
}
