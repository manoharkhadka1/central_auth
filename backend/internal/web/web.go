// Package web serves the two React single-page apps embedded in the binary.
//
// The dist directories are filled by the Docker build (or `make web-embed`)
// and are never committed; only a .gitkeep is tracked so go:embed compiles in
// a fresh checkout. A binary built without the bundles serves a plain
// "frontend not built" page instead of failing.
package web

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:portal/dist
var portalFS embed.FS

//go:embed all:console/dist
var consoleFS embed.FS

// Portal returns the handler for the public login/account SPA.
func Portal() http.Handler { return mustSPA(portalFS, "portal/dist") }

// Console returns the handler for the admin console SPA.
func Console() http.Handler { return mustSPA(consoleFS, "console/dist") }

func mustSPA(efs embed.FS, dir string) http.Handler {
	sub, err := fs.Sub(efs, dir)
	if err != nil {
		panic(err)
	}
	return NewSPA(sub)
}

// SPA serves static files from fsys and falls back to index.html for client-
// side routes.
//
// Caching: Vite emits content-hashed files under /assets/, which are safe to
// cache forever. index.html must always be revalidated, or a deploy leaves
// browsers requesting hashed bundles that no longer exist.
type SPA struct {
	fsys     fs.FS
	files    http.Handler
	index    []byte
	hasIndex bool
}

func NewSPA(fsys fs.FS) *SPA {
	s := &SPA{fsys: fsys, files: http.FileServerFS(fsys)}
	if b, err := fs.ReadFile(fsys, "index.html"); err == nil {
		s.index, s.hasIndex = b, true
	}
	return s
}

const notBuilt = `<!doctype html><meta charset="utf-8"><title>Frontend not built</title>
<body style="font-family:system-ui;padding:3rem;max-width:40rem;margin:auto">
<h1>Frontend not built</h1>
<p>This binary was compiled without the SPA bundle. Build it with Docker
(<code>make build</code>) or run <code>make web-embed</code>, or use the Vite dev
server during development (<code>make dev</code>).</p></body>`

func (s *SPA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	if !s.hasIndex {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(notBuilt))
		return
	}

	p := path.Clean("/" + r.URL.Path)
	name := strings.TrimPrefix(p, "/")

	if name != "" && name != "index.html" {
		if st, err := fs.Stat(s.fsys, name); err == nil && !st.IsDir() {
			if strings.HasPrefix(name, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "public, max-age=3600")
			}
			s.files.ServeHTTP(w, r)
			return
		}
		// A missing hashed asset is a real 404. Serving index.html for it would
		// hand the browser HTML where it expects JavaScript.
		if strings.HasPrefix(name, "assets/") || path.Ext(name) != "" {
			http.NotFound(w, r)
			return
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(s.index)
}
