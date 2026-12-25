package httpx

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"unicode/utf8"
)

// Meta is the request context that security decisions and audit records need.
type Meta struct {
	IP        netip.Addr
	UserAgent string
	RequestID string
}

// IPPtr returns the IP for nullable inet columns.
func (m Meta) IPPtr() *netip.Addr {
	if !m.IP.IsValid() {
		return nil
	}
	ip := m.IP
	return &ip
}

const maxUserAgent = 512

// MetaFrom extracts Meta from a request processed by ClientIP and RequestID.
func MetaFrom(r *http.Request) Meta {
	ua := r.UserAgent()
	if len(ua) > maxUserAgent {
		ua = ua[:maxUserAgent]
		for !utf8.ValidString(ua) {
			ua = ua[:len(ua)-1]
		}
	}
	return Meta{
		IP:        ClientIPFrom(r.Context()),
		UserAgent: strings.ToValidUTF8(ua, ""),
		RequestID: RequestIDFrom(r.Context()),
	}
}

type httpCtxKey struct{}

type httpPair struct {
	w http.ResponseWriter
	r *http.Request
}

// WithHTTP stores the writer and request in ctx. The generated strict API
// handlers receive only a context; this lets them set cookies and read the
// client's metadata.
func WithHTTP(ctx context.Context, w http.ResponseWriter, r *http.Request) context.Context {
	return context.WithValue(ctx, httpCtxKey{}, httpPair{w, r})
}

// HTTPFrom returns the writer and request stored by WithHTTP.
func HTTPFrom(ctx context.Context) (http.ResponseWriter, *http.Request, bool) {
	p, ok := ctx.Value(httpCtxKey{}).(httpPair)
	return p.w, p.r, ok
}
