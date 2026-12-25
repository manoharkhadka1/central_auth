package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func spa() *SPA {
	return NewSPA(fstest.MapFS{
		"index.html":          {Data: []byte("<html>app</html>")},
		"assets/index-abc.js": {Data: []byte("console.log(1)")},
		"favicon.svg":         {Data: []byte("<svg/>")},
	})
}

func get(h http.Handler, method, p string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, p, nil))
	return rec
}

func TestSPA(t *testing.T) {
	s := spa()
	cases := []struct {
		path      string
		code      int
		body      string
		cacheHint string
	}{
		{"/", 200, "app", "no-cache"},
		{"/login", 200, "app", "no-cache"},
		{"/account/security/passkeys", 200, "app", "no-cache"},
		{"/assets/index-abc.js", 200, "console.log", "immutable"},
		{"/favicon.svg", 200, "<svg", "max-age=3600"},
		{"/assets/missing.js", 404, "", ""},
		{"/robots.txt", 404, "", ""},
		{"/../../etc/passwd", 200, "app", "no-cache"}, // cleaned to /etc/passwd: not in the FS, so the SPA shell
	}
	for _, tc := range cases {
		rec := get(s, "GET", tc.path)
		if rec.Code != tc.code {
			t.Errorf("%s: code %d want %d", tc.path, rec.Code, tc.code)
			continue
		}
		if tc.body != "" && !strings.Contains(rec.Body.String(), tc.body) {
			t.Errorf("%s: body %q", tc.path, rec.Body.String())
		}
		if tc.cacheHint != "" && !strings.Contains(rec.Header().Get("Cache-Control"), tc.cacheHint) {
			t.Errorf("%s: cache-control %q want %q", tc.path, rec.Header().Get("Cache-Control"), tc.cacheHint)
		}
	}
}

func TestSPAMethods(t *testing.T) {
	if rec := get(spa(), "POST", "/login"); rec.Code != 405 {
		t.Fatalf("POST got %d", rec.Code)
	}
	if rec := get(spa(), "HEAD", "/login"); rec.Code != 200 || rec.Body.Len() != 0 {
		t.Fatalf("HEAD got %d len %d", rec.Code, rec.Body.Len())
	}
}

func TestSPANotBuilt(t *testing.T) {
	rec := get(NewSPA(fstest.MapFS{".gitkeep": {}}), "GET", "/")
	if rec.Code != 503 || !strings.Contains(rec.Body.String(), "Frontend not built") {
		t.Fatalf("code=%d", rec.Code)
	}
}
