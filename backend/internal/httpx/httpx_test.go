package httpx

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("10.0.0.0/8")}
	cases := []struct {
		name, remote string
		xff          []string
		want         string
	}{
		{"untrusted peer ignores XFF", "203.0.113.9:5555", []string{"1.2.3.4"}, "203.0.113.9"},
		{"trusted peer, single hop", "172.18.0.2:5555", []string{"198.51.100.7"}, "198.51.100.7"},
		{"spoofed left-most entry is ignored", "172.18.0.2:5555", []string{"6.6.6.6, 198.51.100.7"}, "198.51.100.7"},
		{"skips trusted hops", "172.18.0.2:5555", []string{"198.51.100.7, 10.1.1.1"}, "198.51.100.7"},
		{"multiple headers", "172.18.0.2:5555", []string{"6.6.6.6", "198.51.100.7"}, "198.51.100.7"},
		{"malformed hop falls back to peer", "172.18.0.2:5555", []string{"198.51.100.7, garbage"}, "172.18.0.2"},
		{"no XFF from trusted peer", "172.18.0.2:5555", nil, "172.18.0.2"},
		{"ipv4-mapped peer", "[::ffff:172.18.0.2]:1", []string{"198.51.100.7"}, "198.51.100.7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got netip.Addr
			h := ClientIP(trusted)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = ClientIPFrom(r.Context())
			}))
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tc.remote
			for _, v := range tc.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			h.ServeHTTP(httptest.NewRecorder(), r)
			if got.String() != tc.want {
				t.Fatalf("got %s want %s", got, tc.want)
			}
		})
	}
}

func TestAllowedHosts(t *testing.T) {
	h := RequestID(AllowedHosts("id.local")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	for host, want := range map[string]int{"id.local": 200, "ID.LOCAL": 200, "evil.example": 421, "idadmin.local": 421} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Errorf("host %s: got %d want %d", host, rec.Code, want)
		}
	}
}

func TestRecoverWritesProblem(t *testing.T) {
	h := RequestID(Recover(discard())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	})))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 500 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/problem+json") {
		t.Fatalf("code=%d ct=%s", rec.Code, rec.Header().Get("Content-Type"))
	}
	var p Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Code != "internal_error" || p.RequestID == "" || strings.Contains(rec.Body.String(), "boom") {
		t.Fatalf("problem leaked or incomplete: %s", rec.Body.String())
	}
}

func TestSecurityHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	DocumentHeaders(HeaderOptions{HSTS: true})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).
		ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	h := rec.Header()
	for _, k := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Strict-Transport-Security", "Permissions-Policy", "Cross-Origin-Opener-Policy"} {
		if h.Get(k) == "" {
			t.Errorf("missing %s", k)
		}
	}
	csp := h.Get("Content-Security-Policy")
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("weak CSP: %s", csp)
	}

	rec = httptest.NewRecorder()
	APIHeaders(HeaderOptions{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).
		ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS must be off when not requested")
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Error("API CSP should deny everything")
	}
}

func TestCrossOriginProtection(t *testing.T) {
	h := RequestID(CrossOriginProtection(discard())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	cases := []struct {
		method, site, origin string
		want                 int
	}{
		{"POST", "cross-site", "https://evil.example", 403},
		{"POST", "same-origin", "https://id.local", 200},
		{"GET", "cross-site", "https://evil.example", 200}, // safe method
		{"POST", "", "", 200},                              // non-browser client
	}
	for _, tc := range cases {
		r := httptest.NewRequest(tc.method, "https://id.local/api/x", nil)
		if tc.site != "" {
			r.Header.Set("Sec-Fetch-Site", tc.site)
		}
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != tc.want {
			t.Errorf("%s site=%q: got %d want %d", tc.method, tc.site, rec.Code, tc.want)
		}
	}
}

func TestMaxBody(t *testing.T) {
	h := MaxBody(8)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		}
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/", strings.NewReader("0123456789")))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d", rec.Code)
	}
}
