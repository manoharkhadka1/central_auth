// Package httpx holds HTTP plumbing shared by the public and admin servers:
// middleware, security headers, client-IP resolution and RFC 9457 errors.
package httpx

import (
	"context"
	"log/slog"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"centralauth/internal/crypto/token"
)

// RequestID assigns every request a fresh random ID, echoed in X-Request-ID
// and attached to logs and problem responses. Inbound X-Request-ID is ignored:
// a client-chosen ID could be used to forge or collide audit correlations.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := token.Random(12)
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxRequestID, id)))
	})
}

func RequestIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(ctxRequestID).(string)
	return id
}

// RoutePattern returns chi's matched pattern ("/api/meta", "/*"), which keeps
// log and metric cardinality bounded no matter what paths clients send.
func RoutePattern(r *http.Request) string {
	if rc := chi.RouteContext(r.Context()); rc != nil {
		if p := rc.RoutePattern(); p != "" {
			return p
		}
	}
	return "unmatched"
}

// AccessLog writes one structured line per request.
//
// The query string is deliberately never logged: OAuth puts authorization
// codes, state and error details there, and password-reset / magic links carry
// their tokens there. Logs routinely outlive and out-travel the database.
func AccessLog(logger *slog.Logger, server string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(ww, r)
			status := ww.Status()
			if status == 0 {
				status = http.StatusOK
			}
			level := slog.LevelInfo
			switch {
			case status >= 500:
				level = slog.LevelError
			case r.URL.Path == "/livez" || r.URL.Path == "/readyz" || r.URL.Path == "/metrics":
				level = slog.LevelDebug
			}
			logger.LogAttrs(r.Context(), level, "http request",
				slog.String("server", server),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.String("route", RoutePattern(r)),
				slog.Int("status", status),
				slog.Int("bytes", ww.BytesWritten()),
				slog.Float64("duration_ms", float64(time.Since(start).Microseconds())/1000),
				slog.String("ip", ClientIPFrom(r.Context()).String()),
				slog.String("request_id", RequestIDFrom(r.Context())),
			)
		})
	}
}

// Recover turns a panic into a logged 500 problem response.
func Recover(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if v := recover(); v != nil {
					if v == http.ErrAbortHandler {
						panic(v)
					}
					logger.Error("panic serving request",
						"panic", v, "path", r.URL.Path,
						"request_id", RequestIDFrom(r.Context()),
						"stack", string(debug.Stack()))
					WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "")
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// AllowedHosts rejects requests whose Host is not one this server owns, with
// 421 Misdirected Request. URLs are always built from configuration, never
// from Host — this is defence in depth against host-header attacks, and keeps
// the admin server from answering under the public name (or vice versa) if a
// proxy route is ever miswired.
func AllowedHosts(hosts ...string) func(http.Handler) http.Handler {
	allowed := make([]string, 0, len(hosts))
	for _, h := range hosts {
		allowed = append(allowed, strings.ToLower(h))
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !slices.Contains(allowed, strings.ToLower(r.Host)) {
				WriteProblem(w, r, http.StatusMisdirectedRequest, "misdirected_request", "This server does not serve the requested host.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// MaxBody caps request bodies. Auth endpoints take small forms and JSON; a
// large body is either a mistake or an attempt to burn memory or hash time.
func MaxBody(n int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, n)
			next.ServeHTTP(w, r)
		})
	}
}

// NoStore forbids caching of the response anywhere (RFC 6749 §5.1 requires it
// for token responses; we apply it to every API response).
func NoStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		next.ServeHTTP(w, r)
	})
}

// CrossOriginProtection rejects cross-origin state-changing requests using
// Sec-Fetch-Site / Origin (Go 1.25+ net/http). It is the CSRF baseline for the
// cookie-authenticated /api surface; SameSite cookies are the second layer.
func CrossOriginProtection(logger *slog.Logger) func(http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger.Warn("cross-origin request blocked",
			"path", r.URL.Path, "origin", r.Header.Get("Origin"),
			"sec_fetch_site", r.Header.Get("Sec-Fetch-Site"),
			"request_id", RequestIDFrom(r.Context()))
		WriteProblem(w, r, http.StatusForbidden, "cross_origin_request", "Cross-origin requests are not allowed.")
	}))
	return cop.Handler
}
