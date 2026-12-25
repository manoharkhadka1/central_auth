package jobs

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

type memLocker struct {
	mu   sync.Mutex
	held map[int64]bool
	fail bool
}

func (m *memLocker) TryLock(_ context.Context, key int64) (func(), bool, error) {
	if m.fail {
		return nil, false, errors.New("db down")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.held[key] {
		return nil, false, nil
	}
	m.held[key] = true
	return func() { m.mu.Lock(); delete(m.held, key); m.mu.Unlock() }, true, nil
}

func newRunner(l Locker) *Runner {
	return NewRunner(l, slog.New(slog.NewTextHandler(io.Discard, nil)), prometheus.NewRegistry())
}

func TestRunsImmediatelyAndOnInterval(t *testing.T) {
	r := newRunner(&memLocker{held: map[int64]bool{}})
	var n atomic.Int32
	r.Register(Job{Name: "tick", Interval: 10 * time.Millisecond, Run: func(context.Context) error { n.Add(1); return nil }})
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Millisecond)
	defer cancel()
	r.Run(ctx)
	if got := n.Load(); got < 3 {
		t.Fatalf("ran %d times", got)
	}
	if testutil.ToFloat64(r.runs.WithLabelValues("tick", "ok")) < 3 {
		t.Fatal("ok counter not incremented")
	}
}

func TestSkipsWhenLockHeldElsewhere(t *testing.T) {
	l := &memLocker{held: map[int64]bool{lockKey("purge"): true}}
	r := newRunner(l)
	ran := false
	j := Job{Name: "purge", Interval: time.Hour, Timeout: time.Second, Run: func(context.Context) error { ran = true; return nil }}
	r.runOnce(context.Background(), j)
	if ran {
		t.Fatal("job ran without the lock")
	}
	if testutil.ToFloat64(r.runs.WithLabelValues("purge", "skipped")) != 1 {
		t.Fatal("skip not counted")
	}
}

func TestFailuresAreCountedNotFatal(t *testing.T) {
	r := newRunner(&memLocker{held: map[int64]bool{}})
	j := Job{Name: "bad", Interval: time.Hour, Timeout: time.Second, Run: func(context.Context) error { return errors.New("x") }}
	r.runOnce(context.Background(), j)
	r.runOnce(context.Background(), j) // lock was released after the failure
	if testutil.ToFloat64(r.runs.WithLabelValues("bad", "error")) != 2 {
		t.Fatal("errors not counted")
	}

	r2 := newRunner(&memLocker{fail: true})
	r2.runOnce(context.Background(), j)
	if testutil.ToFloat64(r2.runs.WithLabelValues("bad", "error")) != 1 {
		t.Fatal("lock error not counted")
	}
}

func TestLockKeyStable(t *testing.T) {
	if lockKey("a") != lockKey("a") || lockKey("a") == lockKey("b") || lockKey("a") < 0 {
		t.Fatal("lock key must be stable, distinct and non-negative")
	}
}
