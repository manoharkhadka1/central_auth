package app

import (
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"centralauth/internal/api"
	"centralauth/internal/config"
	"centralauth/internal/httpx"
	"centralauth/internal/observability"
)

const maxAPIBody = 1 << 20 // 1 MiB

type routerDeps struct {
	cfg     *config.Config
	logger  *slog.Logger
	metrics *observability.Metrics
	public  *api.Public
	admin   *api.Admin
	spa     http.Handler
	oidc    http.Handler // nil until wired (tests without OIDC)
}

// base applies the middleware every external request gets, outermost first:
// request ID → client IP → access log → metrics → panic recovery → host check.
// Recovery sits inside the logger so a panic is logged with its 500.
func base(r chi.Router, d routerDeps, server, host string) {
	r.Use(
		httpx.RequestID,
		httpx.ClientIP(d.cfg.TrustedProxies),
		httpx.AccessLog(d.logger, server),
		d.metrics.Middleware(server),
		httpx.Recover(d.logger),
		httpx.AllowedHosts(host),
	)
}

func apiMiddleware(d routerDeps, h httpx.HeaderOptions) []func(http.Handler) http.Handler {
	return []func(http.Handler) http.Handler{
		httpx.APIHeaders(h),
		httpx.NoStore,
		httpx.MaxBody(maxAPIBody),
		httpx.CrossOriginProtection(d.logger),
	}
}

// jsonNotFound reserves a subtree for a later phase: it must 404 as JSON now
// rather than fall through to the SPA and answer HTML with a 200.
func jsonNotFound(r chi.Router, prefix string, h httpx.HeaderOptions) {
	r.Route(prefix, func(sub chi.Router) {
		sub.Use(httpx.APIHeaders(h))
		sub.HandleFunc("/*", httpx.NotFound)
		sub.HandleFunc("/", httpx.NotFound)
	})
}

// newPublicRouter serves the public host: OIDC (Phase 2), the public JSON API
// and the portal SPA.
func newPublicRouter(d routerDeps) http.Handler {
	h := httpx.HeaderOptions{HSTS: d.cfg.IsProduction()}
	r := chi.NewRouter()
	base(r, d, "public", d.cfg.PublicURL.Host)

	r.Route("/api", func(sub chi.Router) {
		sub.Use(apiMiddleware(d, h)...)
		sub.NotFound(httpx.NotFound)
		sub.MethodNotAllowed(httpx.MethodNotAllowed)
		api.MountPublic(sub, d.public, d.logger)
	})

	// Social sign-in round trips: full-page redirects, never cached.
	if d.public != nil && d.public.Identity != nil {
		social := []func(http.Handler) http.Handler{httpx.APIHeaders(h), httpx.NoStore}
		r.With(social...).Get("/auth/social/{provider}/start", d.public.SocialStart)
		r.With(social...).Get("/auth/social/{provider}/callback", d.public.SocialCallback)
	}

	if d.oidc != nil {
		// OAuth/OIDC endpoints. No CrossOriginProtection here: the token,
		// userinfo, revocation and introspection endpoints are legitimately
		// called cross-origin (authenticated by client credentials or bearer
		// tokens, never cookies); the provider's CORS policy disallows
		// credentials.
		oidcMW := []func(http.Handler) http.Handler{httpx.APIHeaders(h), httpx.MaxBody(maxAPIBody), oidcCaching}
		r.With(oidcMW...).Handle("/oauth2/*", d.oidc)
		r.With(oidcMW...).Handle("/.well-known/*", d.oidc)
	} else {
		jsonNotFound(r, "/oauth2", h)
		jsonNotFound(r, "/.well-known", h)
	}

	r.With(httpx.DocumentHeaders(h)).Handle("/*", d.spa)
	return r
}

// newAdminRouter serves the admin host: the admin JSON API and the console SPA.
// Nothing else this service offers is reachable under the admin hostname.
func newAdminRouter(d routerDeps) http.Handler {
	h := httpx.HeaderOptions{HSTS: d.cfg.IsProduction()}
	r := chi.NewRouter()
	base(r, d, "admin", d.cfg.AdminURL.Host)

	r.Route("/api", func(sub chi.Router) {
		sub.Use(apiMiddleware(d, h)...)
		sub.NotFound(httpx.NotFound)
		sub.MethodNotAllowed(httpx.MethodNotAllowed)
		sub.Route("/admin/v1", func(v1 chi.Router) {
			v1.NotFound(httpx.NotFound)
			v1.MethodNotAllowed(httpx.MethodNotAllowed)
			api.MountAdmin(v1, d.admin, d.logger)
		})
	})

	r.With(httpx.DocumentHeaders(h)).Handle("/*", d.spa)
	return r
}

// newInternalRouter serves probes and metrics. It is bound to loopback in the
// compose files and must never be routed by the reverse proxy.
func newInternalRouter(m *observability.Metrics, checks ...observability.Check) http.Handler {
	r := chi.NewRouter()
	r.Get("/livez", observability.Livez)
	r.Get("/readyz", observability.Readyz(checks...))
	r.Get("/version", observability.Version)
	r.Handle("/metrics", m.Handler())
	return r
}

// oidcCaching: token-bearing responses must never be cached (RFC 6749 §5.1);
// the JWKS and metadata are public and may be cached briefly so relying
// parties do not hammer us (rotation publishes keys well ahead of use).
func oidcCaching(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/jwks", "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server":
			w.Header().Set("Cache-Control", "public, max-age=300")
		default:
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
		}
		next.ServeHTTP(w, r)
	})
}
