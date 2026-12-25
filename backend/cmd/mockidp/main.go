// Command mockidp runs a fake Google / Microsoft / LINE for local development
// and end-to-end tests. It signs in anyone as anyone: never deploy it.
//
//	MOCKIDP_ADDR          listen address (default :9000)
//	MOCKIDP_BASE          URL Central Auth uses to reach it (issuer, token, keys)
//	MOCKIDP_BROWSER_BASE  URL a browser uses to reach it (sign-in page)
//	MOCKIDP_<PROVIDER>_CLIENT_ID / _SECRET   for google, microsoft, line
package main

import (
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"centralauth/internal/testutil/mockidp"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	clients := map[string]mockidp.Client{}
	for _, p := range []string{"google", "microsoft", "line"} {
		up := strings.ToUpper(p)
		if id := os.Getenv("MOCKIDP_" + up + "_CLIENT_ID"); id != "" {
			clients[p] = mockidp.Client{ID: id, Secret: os.Getenv("MOCKIDP_" + up + "_CLIENT_SECRET")}
		}
	}
	s := mockidp.New(env("MOCKIDP_BASE", "http://localhost:9000"), os.Getenv("MOCKIDP_BROWSER_BASE"), clients)
	addr := env("MOCKIDP_ADDR", ":9000")
	log.Printf("mockidp: listening on %s (issuer base %s, browser base %s) — test use only", addr, s.Base, s.BrowserBase)
	srv := &http.Server{Addr: addr, Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
