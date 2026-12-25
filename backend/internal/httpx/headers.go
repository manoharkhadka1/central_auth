package httpx

import (
	"net/http"
	"strings"
)

// Content-Security-Policy for the React SPAs. The bundles are built with no
// inline scripts or styles, so 'self' is the whole policy: an injected
// <script> or inline handler has nowhere to run from. React's style prop and
// animation libraries write through the CSSOM, which style-src does not govern.
var spaCSP = strings.Join([]string{
	"default-src 'self'",
	"script-src 'self'",
	"style-src 'self'",
	"img-src 'self' data: blob:",
	"font-src 'self'",
	"connect-src 'self'",
	"manifest-src 'self'",
	"worker-src 'self'",
	"object-src 'none'",
	"base-uri 'none'",
	"form-action 'self'",
	"frame-ancestors 'none'",
	"upgrade-insecure-requests",
}, "; ")

// Trusted Types are rolled out report-only first; they become enforcing in the
// hardening phase once every dependency is verified clean in the browser.
const spaCSPReportOnly = "require-trusted-types-for 'script'; trusted-types default"

// API responses are data, never documents: nothing may load or frame them.
const apiCSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// WebAuthn needs publickey-credentials-* on our own origin; everything else that
// could be abused from an auth page is switched off.
const permissionsPolicy = "accelerometer=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), " +
	"magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=(), browsing-topics=(), " +
	"publickey-credentials-get=(self), publickey-credentials-create=(self)"

// HeaderOptions controls environment-dependent headers.
type HeaderOptions struct {
	// HSTS is emitted only in production: HSTS on a dev .local name pins the
	// browser to https for that name for the max-age, which is merely annoying,
	// but on a misconfigured shared host it can lock people out.
	HSTS bool
}

func setCommon(h http.Header, o HeaderOptions) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Origin-Agent-Cluster", "?1")
	h.Set("X-Permitted-Cross-Domain-Policies", "none")
	h.Set("Permissions-Policy", permissionsPolicy)
	if o.HSTS {
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	}
}

// DocumentHeaders hardens HTML/asset responses (the SPAs).
func DocumentHeaders(o HeaderOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			setCommon(h, o)
			h.Set("Content-Security-Policy", spaCSP)
			h.Set("Content-Security-Policy-Report-Only", spaCSPReportOnly)
			next.ServeHTTP(w, r)
		})
	}
}

// APIHeaders hardens JSON responses.
func APIHeaders(o HeaderOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			setCommon(h, o)
			h.Set("Content-Security-Policy", apiCSP)
			next.ServeHTTP(w, r)
		})
	}
}
