package ratelimit

import (
	"context"
	"testing"
	"time"

	"centralauth/internal/store/dbgen"
)

type memQ struct{ counts map[string]int32 }

func (m *memQ) HitRateLimit(_ context.Context, a dbgen.HitRateLimitParams) (dbgen.HitRateLimitRow, error) {
	m.counts[a.Key]++
	return dbgen.HitRateLimitRow{Count: m.counts[a.Key], ExpiresAt: time.Now().Add(time.Duration(a.WindowSeconds) * time.Second)}, nil
}

func TestLimiter(t *testing.T) {
	q := &memQ{counts: map[string]int32{}}
	l := New(q, 1)
	rule := Rule{"t", 2, time.Minute}
	ctx := context.Background()
	for i := 1; i <= 2; i++ {
		if r, _ := l.Hit(ctx, rule, "1.2.3.4"); !r.Allowed {
			t.Fatalf("hit %d should pass", i)
		}
	}
	r, _ := l.Hit(ctx, rule, "1.2.3.4")
	if r.Allowed || !r.JustTripped || r.RetryAfter <= 0 || r.RetryAfter > time.Minute {
		t.Fatalf("third hit: %+v", r)
	}
	if r, _ := l.Hit(ctx, rule, "1.2.3.4"); r.JustTripped {
		t.Fatal("JustTripped must fire once per window")
	}
	if r, _ := l.Hit(ctx, rule, "5.6.7.8"); !r.Allowed {
		t.Fatal("keys are independent")
	}
	for k := range q.counts {
		if len(k) > 40 || k[:2] != "t:" {
			t.Fatalf("key must be namespaced and hashed, got %q", k)
		}
	}
}

func TestMultiplier(t *testing.T) {
	l := New(&memQ{counts: map[string]int32{}}, 3)
	rule := Rule{"m", 1, time.Minute}
	for i := 1; i <= 3; i++ {
		if r, _ := l.Hit(context.Background(), rule, "k"); !r.Allowed {
			t.Fatalf("hit %d should pass with multiplier 3", i)
		}
	}
	if r, _ := l.Hit(context.Background(), rule, "k"); r.Allowed {
		t.Fatal("4th hit must be limited")
	}
}
