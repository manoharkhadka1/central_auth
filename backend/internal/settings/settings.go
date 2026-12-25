// Package settings exposes typed access to the system_settings table.
//
// Reads are served from a short-lived in-memory snapshot. Settings change
// rarely (an admin edits them) and are read on hot paths such as every portal
// page load, so a few seconds of staleness is the right trade. Writes
// invalidate this process's snapshot immediately; other replicas converge
// within the TTL.
package settings

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"centralauth/internal/store/dbgen"
)

// Known keys. Each has a typed accessor and a compiled-in default, so a missing
// or malformed row degrades to the default instead of failing a request.
const (
	KeyProductName         = "branding.product_name"
	KeyRegistrationEnabled = "registration.enabled"
	KeyDefaultLocale       = "i18n.default_locale"
)

type querier interface {
	ListSettings(ctx context.Context) ([]dbgen.SystemSetting, error)
}

type Service struct {
	q      querier
	ttl    time.Duration
	logger *slog.Logger
	now    func() time.Time

	mu       sync.Mutex
	snapshot map[string]json.RawMessage
	loadedAt time.Time
}

func New(q querier, ttl time.Duration, logger *slog.Logger) *Service {
	return &Service{q: q, ttl: ttl, logger: logger, now: time.Now}
}

// Invalidate drops the cached snapshot (call after writing a setting).
func (s *Service) Invalidate() {
	s.mu.Lock()
	s.snapshot = nil
	s.mu.Unlock()
}

func (s *Service) load(ctx context.Context) map[string]json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snapshot != nil && s.now().Sub(s.loadedAt) < s.ttl {
		return s.snapshot
	}
	rows, err := s.q.ListSettings(ctx)
	if err != nil {
		// Serve the stale snapshot (or defaults) rather than failing the caller.
		s.logger.Error("settings: load failed; using last known values", "error", err)
		if s.snapshot == nil {
			return map[string]json.RawMessage{}
		}
		return s.snapshot
	}
	m := make(map[string]json.RawMessage, len(rows))
	for _, r := range rows {
		m[r.Key] = r.Value
	}
	s.snapshot, s.loadedAt = m, s.now()
	return m
}

func get[T any](ctx context.Context, s *Service, key string, def T) T {
	raw, ok := s.load(ctx)[key]
	if !ok {
		return def
	}
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		s.logger.Error("settings: malformed value; using default", "key", key, "error", fmt.Sprint(err))
		return def
	}
	return v
}

func (s *Service) ProductName(ctx context.Context) string {
	return get(ctx, s, KeyProductName, "Central Auth")
}

func (s *Service) RegistrationEnabled(ctx context.Context) bool {
	return get(ctx, s, KeyRegistrationEnabled, true)
}

// DefaultLocale is always one of SupportedLocales.
func (s *Service) DefaultLocale(ctx context.Context) string {
	l := get(ctx, s, KeyDefaultLocale, "ja")
	for _, sl := range SupportedLocales {
		if l == sl {
			return l
		}
	}
	return "ja"
}

// SupportedLocales is the set of UI languages, default first.
var SupportedLocales = []string{"ja", "en"}
