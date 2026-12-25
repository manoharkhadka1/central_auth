// Package api implements the generated OpenAPI server interfaces and mounts
// them on chi routers.
//
// Contracts live in backend/api/*.yaml. After editing a spec run `make gen`;
// the build then fails until the strict interfaces below are satisfied, which
// is what keeps the spec, the server and the TypeScript client in lockstep.
package api

//go:generate sh -c "cd ../.. && go tool oapi-codegen -config api/public.cfg.yaml api/public.yaml"
//go:generate sh -c "cd ../.. && go tool oapi-codegen -config api/admin.cfg.yaml api/admin.yaml"

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"

	"centralauth/internal/api/adminapi"
	"centralauth/internal/api/publicapi"
	"centralauth/internal/apperr"
	"centralauth/internal/httpx"
)

// errorHandlers maps the generated code's errors onto RFC 9457 problems.
// Request errors (undecodable JSON, bad parameters) are the client's 400.
// Handler errors: an *apperr.Error is rendered as-is (status, code, field
// errors, Retry-After); anything else is our bug — logged with detail,
// returned as an opaque 500.
func errorHandlers(logger *slog.Logger) (req, resp func(http.ResponseWriter, *http.Request, error)) {
	req = func(w http.ResponseWriter, r *http.Request, err error) {
		httpx.WriteProblem(w, r, http.StatusBadRequest, apperr.CodeInvalidRequest, "Malformed request.")
	}
	resp = func(w http.ResponseWriter, r *http.Request, err error) {
		if e, ok := apperr.As(err); ok {
			p := httpx.Problem{Status: e.Status, Code: e.Code, Detail: e.Detail}
			if e.RetryAfter > 0 {
				p.RetryAfter = int(math.Ceil(e.RetryAfter.Seconds()))
			}
			for _, f := range e.Fields {
				p.Errors = append(p.Errors, httpx.FieldError{Field: f.Field, Code: f.Code})
			}
			httpx.WriteProblemFull(w, r, p)
			return
		}
		if errors.Is(err, context.Canceled) {
			return // client went away; nothing to answer
		}
		logger.Error("api handler failed", "path", r.URL.Path, "error", err, "request_id", httpx.RequestIDFrom(r.Context()))
		httpx.WriteProblem(w, r, http.StatusInternalServerError, "internal_error", "")
	}
	return req, resp
}

// withHTTP exposes the writer and request to strict handlers (for cookies and
// client metadata) through the context.
func withHTTP(f publicapi.StrictHandlerFunc, _ string) publicapi.StrictHandlerFunc {
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, req any) (any, error) {
		return f(httpx.WithHTTP(ctx, w, r), w, r, req)
	}
}

// MountPublic registers the public API operations on r, which the caller has
// already scoped to /api.
func MountPublic(r chi.Router, impl publicapi.StrictServerInterface, logger *slog.Logger) {
	reqErr, respErr := errorHandlers(logger)
	si := publicapi.NewStrictHandlerWithOptions(impl, []publicapi.StrictMiddlewareFunc{withHTTP}, publicapi.StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  reqErr,
		ResponseErrorHandlerFunc: respErr,
	})
	publicapi.HandlerWithOptions(si, publicapi.ChiServerOptions{BaseRouter: r, ErrorHandlerFunc: reqErr})
}

// MountAdmin registers the admin API operations on r, which the caller has
// already scoped to /api/admin/v1.
func MountAdmin(r chi.Router, impl adminapi.StrictServerInterface, logger *slog.Logger) {
	reqErr, respErr := errorHandlers(logger)
	si := adminapi.NewStrictHandlerWithOptions(impl, nil, adminapi.StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  reqErr,
		ResponseErrorHandlerFunc: respErr,
	})
	adminapi.HandlerWithOptions(si, adminapi.ChiServerOptions{BaseRouter: r, ErrorHandlerFunc: reqErr})
}
