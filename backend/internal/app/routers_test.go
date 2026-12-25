package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"centralauth/internal/api"
	"centralauth/internal/config"
	"centralauth/internal/observability"
	"centralauth/internal/settings"
	"centralauth/internal/store/dbgen"
	"centralauth/internal/web"
)

type noSettings struct{}

func (noSettings) ListSettings(context.Context) ([]dbgen.SystemSetting, error) { return nil, nil }

func testRouters(t *testing.T) (public, admin http.Handler) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{
		Env:       config.EnvDevelopment,
		PublicURL: &url.URL{Scheme: "https", Host: "id.local"},
		AdminURL:  &url.URL{Scheme: "https", Host: "idadmin.local"},
	}
	svc := settings.New(noSettings{}, time.Minute, logger)
	d := routerDeps{
		cfg: cfg, logger: logger, metrics: observability.NewMetrics(),
		public: &api.Public{Settings: svc},
		admin:  &api.Admin{Config: cfg, Settings: svc},
	}
	pd, ad := d, d
	pd.spa = web.NewSPA(fstest.MapFS{"index.html": {Data: []byte("<html>portal</html>")}})
	ad.spa = web.NewSPA(fstest.MapFS{"index.html": {Data: []byte("<html>console</html>")}})
	return newPublicRouter(pd), newAdminRouter(ad)
}

func do(h http.Handler, method, host, path string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+host+path, nil)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestPublicRouter(t *testing.T) {
	pub, _ := testRouters(t)

	rec := do(pub, "GET", "id.local", "/api/meta", nil)
	if rec.Code != 200 {
		t.Fatalf("meta: %d %s", rec.Code, rec.Body)
	}
	var meta map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if meta["product_name"] != "Central Auth" || meta["default_locale"] != "ja" {
		t.Fatalf("meta = %v", meta)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatal("API responses must be no-store with the API CSP")
	}

	for _, p := range []string{"/api/nope", "/oauth2/authorize", "/.well-known/openid-configuration", "/api/admin/v1/meta"} {
		rec := do(pub, "GET", "id.local", p, nil)
		if rec.Code != 404 || !strings.Contains(rec.Header().Get("Content-Type"), "problem+json") {
			t.Errorf("%s: want JSON 404, got %d %s", p, rec.Code, rec.Header().Get("Content-Type"))
		}
	}

	rec = do(pub, "GET", "id.local", "/login", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "portal") {
		t.Fatalf("spa: %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatal("SPA must carry the document CSP")
	}

	if rec := do(pub, "GET", "idadmin.local", "/api/meta", nil); rec.Code != 421 {
		t.Fatalf("admin host on public server: %d", rec.Code)
	}

	rec = do(pub, "POST", "id.local", "/api/meta", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"})
	if rec.Code != 403 {
		t.Fatalf("cross-site POST: %d", rec.Code)
	}
	if rec := do(pub, "POST", "id.local", "/api/meta", map[string]string{"Sec-Fetch-Site": "same-origin"}); rec.Code != 405 {
		t.Fatalf("same-origin POST to GET-only route: %d", rec.Code)
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Fatal("missing request id")
	}
}

func TestAdminRouter(t *testing.T) {
	_, adm := testRouters(t)

	rec := do(adm, "GET", "idadmin.local", "/api/admin/v1/meta", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"environment":"development"`) {
		t.Fatalf("admin meta: %d %s", rec.Code, rec.Body)
	}
	if rec := do(adm, "GET", "idadmin.local", "/api/meta", nil); rec.Code != 404 {
		t.Fatalf("public API must not exist on the admin host: %d", rec.Code)
	}
	if rec := do(adm, "GET", "idadmin.local", "/users/123", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "console") {
		t.Fatalf("console deep link: %d", rec.Code)
	}
	if rec := do(adm, "GET", "id.local", "/", nil); rec.Code != 421 {
		t.Fatalf("public host on admin server: %d", rec.Code)
	}
}
