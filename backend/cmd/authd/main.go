// Command authd is the Central Auth server.
//
//	authd serve        public + admin + internal HTTP servers
//	authd worker       background jobs
//	authd healthcheck  exit 0 if the local internal listener is live (for Docker)
//	authd version
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"centralauth/internal/app"
	"centralauth/internal/config"
	"centralauth/internal/logging"
	"centralauth/internal/version"
)

const usage = `usage: authd <command>

commands:
  serve        run the public, admin and internal HTTP servers
  worker       run background jobs
  healthcheck  probe the local internal listener (Docker HEALTHCHECK)
  version      print build information
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch cmd := os.Args[1]; cmd {
	case "serve", "worker":
		os.Exit(run(cmd))
	case "healthcheck":
		os.Exit(healthcheck())
	case "version", "--version", "-v":
		b, _ := json.MarshalIndent(version.Get(), "", "  ")
		fmt.Println(string(b))
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
}

func run(mode string) int {
	cfg, err := config.Load()
	if err != nil {
		// No logger yet: configuration decides its format.
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	logger := logging.New(cfg.LogFormat, cfg.LogLevel)
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if mode == "serve" {
		err = app.Serve(ctx, cfg, logger)
	} else {
		err = app.Worker(ctx, cfg, logger)
	}
	if err != nil && ctx.Err() == nil {
		logger.Error("exiting with error", "mode", mode, "error", err)
		return 1
	}
	logger.Info("stopped", "mode", mode)
	return 0
}

// healthcheck exists because the runtime image is distroless: there is no
// shell, curl or wget for a HEALTHCHECK to call.
func healthcheck() int {
	addr := os.Getenv("AUTH_INTERNAL_ADDR")
	if addr == "" {
		addr = ":9090"
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck: bad AUTH_INTERNAL_ADDR:", err)
		return 1
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/livez")
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "healthcheck: status", resp.StatusCode)
		return 1
	}
	return 0
}
