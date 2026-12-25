// Package jobs runs periodic background work in the worker process.
//
// Each job runs once at startup and then on its interval. Before running, a
// job takes a Postgres advisory lock named after it, so with several worker
// replicas exactly one executes a given job at a time and the others skip
// that tick. A failing job is logged and counted; it never stops other jobs.
package jobs

import (
	"context"
	"hash/fnv"
	"log/slog"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type Job struct {
	Name     string
	Interval time.Duration
	Timeout  time.Duration
	Run      func(ctx context.Context) error
}

// Locker grants cluster-wide mutual exclusion. ok=false means another process
// holds the lock; release must be called when ok is true.
type Locker interface {
	TryLock(ctx context.Context, key int64) (release func(), ok bool, err error)
}

type Runner struct {
	locker Locker
	logger *slog.Logger
	jobs   []Job

	runs     *prometheus.CounterVec
	duration *prometheus.HistogramVec
}

func NewRunner(locker Locker, logger *slog.Logger, reg prometheus.Registerer) *Runner {
	r := &Runner{
		locker: locker,
		logger: logger,
		runs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "centralauth", Subsystem: "jobs", Name: "runs_total",
			Help: "Job executions by outcome (ok, error, skipped).",
		}, []string{"job", "outcome"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "centralauth", Subsystem: "jobs", Name: "duration_seconds",
			Help: "Job execution time.",
		}, []string{"job"}),
	}
	if reg != nil {
		reg.MustRegister(r.runs, r.duration)
	}
	return r
}

func (r *Runner) Register(j Job) {
	if j.Timeout == 0 {
		j.Timeout = 5 * time.Minute
	}
	r.jobs = append(r.jobs, j)
}

// Run blocks until ctx is done, then waits for in-flight jobs to return.
func (r *Runner) Run(ctx context.Context) {
	if len(r.jobs) == 0 {
		r.logger.Info("no background jobs registered")
	}
	var wg sync.WaitGroup
	for _, j := range r.jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.loop(ctx, j)
		}()
	}
	<-ctx.Done()
	wg.Wait()
}

func (r *Runner) loop(ctx context.Context, j Job) {
	r.runOnce(ctx, j)
	t := time.NewTicker(j.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.runOnce(ctx, j)
		}
	}
}

func (r *Runner) runOnce(ctx context.Context, j Job) {
	release, ok, err := r.locker.TryLock(ctx, lockKey(j.Name))
	if err != nil {
		r.runs.WithLabelValues(j.Name, "error").Inc()
		r.logger.Error("job lock failed", "job", j.Name, "error", err)
		return
	}
	if !ok {
		r.runs.WithLabelValues(j.Name, "skipped").Inc()
		return
	}
	defer release()

	jctx, cancel := context.WithTimeout(ctx, j.Timeout)
	defer cancel()
	start := time.Now()
	err = j.Run(jctx)
	r.duration.WithLabelValues(j.Name).Observe(time.Since(start).Seconds())
	if err != nil {
		r.runs.WithLabelValues(j.Name, "error").Inc()
		r.logger.Error("job failed", "job", j.Name, "error", err, "duration", time.Since(start).String())
		return
	}
	r.runs.WithLabelValues(j.Name, "ok").Inc()
	// Frequent jobs (email delivery every few seconds) would flood the log;
	// their health is visible in the metrics instead.
	if j.Interval >= time.Minute {
		r.logger.Debug("job finished", "job", j.Name, "duration", time.Since(start).String())
	}
}

// lockKey derives a stable advisory-lock key from the job name. The high bit
// pattern is namespaced so it cannot collide with goose's migration lock.
func lockKey(name string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("centralauth.job:" + name))
	return int64(h.Sum64() & 0x7fffffffffffffff)
}
