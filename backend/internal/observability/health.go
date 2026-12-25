package observability

import (
	"context"
	"net/http"
	"time"

	"centralauth/internal/httpx"
	"centralauth/internal/version"
)

// Check is one readiness dependency.
type Check struct {
	Name string
	Fn   func(context.Context) error
}

// Livez reports that the process is up. It checks nothing external on purpose:
// a liveness failure gets the container restarted, and restarting will not fix
// an unreachable database.
func Livez(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// Readyz runs every check; any failure yields 503 so traffic is withheld.
// Error details stay in the response because this listener is internal-only.
func Readyz(checks ...Check) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		status := http.StatusOK
		results := map[string]string{}
		for _, c := range checks {
			if err := c.Fn(ctx); err != nil {
				status = http.StatusServiceUnavailable
				results[c.Name] = err.Error()
			} else {
				results[c.Name] = "ok"
			}
		}
		state := "ok"
		if status != http.StatusOK {
			state = "unavailable"
		}
		httpx.WriteJSON(w, status, map[string]any{"status": state, "checks": results})
	}
}

// Version reports build metadata.
func Version(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, version.Get())
}
