# ADR-0005: Hostnames and the development environment

**Status:** accepted (2026-12-25)

## Decision
- Development uses `id.localhost` (portal / issuer) and `idadmin.localhost`
  (console). `*.localhost` resolves to loopback in browsers and curl with no
  `/etc/hosts` edits or sudo, and these names do not collide with the old
  service (`auth.localhost`), so both run side by side until cutover.
- Hostnames are configuration (`PUBLIC_HOST` / `ADMIN_HOST`). Production uses
  real domains. Config refuses identical public and admin hostnames, and
  refuses non-https in production.
- Routing goes through the shared caddy-docker-proxy via container labels. In
  dev the labels sit on the Vite container, which proxies API paths to authd
  with the Host header pinned. In the production-shaped stack they sit on authd.
- Dev containers run as the host UID/GID, so nothing in the source tree becomes
  root-owned. The web container uses a glibc Node image, so the host's
  `node_modules` works as-is.

## Note on direct container access
Containers on the shared `caddy` network can reach authd's ports without going
through Caddy. Every protection therefore lives in the app itself (host check,
admin sessions, MFA). Caddy rules are only defence in depth.
