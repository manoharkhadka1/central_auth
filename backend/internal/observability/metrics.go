// Package observability provides Prometheus metrics and health probes.
// Everything here is served on the internal listener only, never through the
// reverse proxy.
package observability

import (
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"centralauth/internal/httpx"
	"centralauth/internal/version"
)

type Metrics struct {
	Registry *prometheus.Registry

	httpRequests *prometheus.HistogramVec
}

func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	build := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "centralauth",
		Name:      "build_info",
		Help:      "Build metadata; always 1.",
	}, []string{"version", "commit", "go_version"})
	vi := version.Get()
	build.WithLabelValues(vi.Version, vi.Commit, vi.GoVersion).Set(1)

	m := &Metrics{
		Registry: reg,
		httpRequests: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "centralauth",
			Subsystem: "http",
			Name:      "request_duration_seconds",
			Help:      "HTTP request latency by server, route pattern and status.",
			Buckets:   []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10},
		}, []string{"server", "method", "route", "status"}),
	}
	reg.MustRegister(build, m.httpRequests)
	return m
}

// Middleware records request latency. The route label is chi's pattern, never
// the raw path, so cardinality stays bounded.
func (m *Metrics) Middleware(server string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(ww, r)
			status := ww.Status()
			if status == 0 {
				status = http.StatusOK
			}
			m.httpRequests.WithLabelValues(server, r.Method, httpx.RoutePattern(r), strconv.Itoa(status)).
				Observe(time.Since(start).Seconds())
		})
	}
}

// Handler exposes the registry in Prometheus text format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})
}
