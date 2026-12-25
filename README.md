# Central Auth

A modern, security-first single sign-on service: one account, per-application
roles and permissions, passkeys and strong MFA. It is the successor to
`auth_service`: a separate codebase built from scratch, which will take over
from it through a data migration (Phase 9).

- **Backend:** Go 1.27 · chi · pgx + sqlc · goose · OpenAPI (oapi-codegen) · zitadel/oidc (Phase 2)
- **Frontend:** React 19 · TypeScript 6 · Vite 8 · TanStack Router/Query · Tailwind v4 · Radix · i18next (ja/en)
- **Data:** PostgreSQL 18
- **Runtime:** one 55 MB distroless, non-root image running as `serve` and `worker`, behind Caddy

> **Status: Phase 4 (social login) complete.** Google, Microsoft and LINE
> sign-in with safe account linking, accounts without an email address, and
> LINE LIFF token exchange, on top of passkeys and MFA (Phase 3) and the OIDC
> provider (Phase 2). In development the providers are mocked at
> https://idp.id.localhost. Next: Phase 5, authorization. See
> [docs/ROADMAP.md](docs/ROADMAP.md), [docs/integration.md](docs/integration.md)
> (for app developers) and [docs/design/](docs/design/).

## Quick start (development)

Prerequisites: Docker with Compose v2.24+, and the shared Caddy proxy from
`/var/www/caddy` running (it owns the external `caddy` network).

```bash
make dev
```

| URL | What |
|---|---|
| https://id.localhost | Portal: login and account (Vite + HMR) |
| https://idadmin.localhost | Admin console (Vite + HMR) |
| https://mail.id.localhost | Mailpit: every email the app sends |
| `127.0.0.1:5434` | PostgreSQL (`make psql`) |

`*.localhost` resolves to 127.0.0.1 with no `/etc/hosts` changes. Caddy serves
it with its local CA; trust that CA once (see `/var/www/caddy/README.md`) to
avoid certificate warnings.

`make dev` creates secrets on first run (`deploy/secrets/`). **Back up
`kek` and `password_pepper`.** Losing them makes encrypted data and every
password hash unusable.

Go changes hot-reload (air). Frontend changes hot-reload (Vite). Migrations
apply when authd starts.

## Production-shaped run

```bash
make up       # builds the real image; migrate job -> authd + worker (+ Mailpit)
make smoke    # headless-Chrome check: zero CSP violations, pages render
make e2e      # Playwright journeys (also against `make dev`), with a CSP guard
make up-down
```

For a real deployment see `deploy/compose.prod.yml` (pinned image, resource
limits, nightly backups) and [docs/runbooks](docs/runbooks).

## Register an application (until the admin console in Phase 6)

```bash
docker compose -f deploy/compose.yml -f deploy/compose.dev.yml exec authd \
  go run ./cmd/authctl apps create --name "My App" --type web \
  --redirect-uri https://myapp.localhost/callback   # add --require-mfa to demand a second factor
```

See [docs/integration.md](docs/integration.md) for the OIDC settings.

## Everyday commands

```bash
make            # list every target
make test       # Go + frontend unit tests
make test-integration   # Go tests against a real PostgreSQL (testcontainers)
make e2e        # Playwright: register → verify → sign in → reset → sign out (real email via Mailpit)
make lint       # go vet, gofmt, ESLint, tsc
make gen        # regenerate sqlc + OpenAPI server + TS client
```

## Layout

```
backend/
  cmd/authd        server: serve | worker | healthcheck | version
  cmd/authctl      operator CLI (migrations; destructive commands are guarded)
  api/*.yaml       OpenAPI contracts: source of truth for Go + TS
  db/migrations    goose SQL migrations (embedded; never edit an applied one)
  db/queries       sqlc queries -> internal/store/dbgen
  internal/        app wiring, config, httpx, store, settings, jobs, crypto, web, ...
frontend/
  apps/portal      public host: login, registration, MFA, consent, account
  apps/console     admin host: the admin console
  packages/ui      design system (tokens, components, aurora brand)
  packages/i18n    ja/en dictionaries (type-checked keys)
  packages/api     generated, typed API client
deploy/
  docker/Dockerfile   web -> build -> runtime (distroless) | dev (air)
  compose.yml         base (production-shaped)
  compose.dev.yml     dev overrides
  compose.prod.yml    production overrides
docs/             roadmap, ADRs, runbooks
```

## Security posture (what is already enforced)

- Separate public and admin origins. Each server answers only its own `Host`
  (421 otherwise), and the admin API does not exist on the public host.
- Strict CSP with no `unsafe-inline` or `unsafe-eval`, and Trusted Types in
  report-only mode. The smoke test verifies zero violations against the real
  bundle.
- HSTS (production), COOP/CORP, a Permissions-Policy that allows only WebAuthn,
  `no-referrer`, and `no-store` on every API response.
- CSRF baseline: Go's `http.CrossOriginProtection` on `/api/*`.
- Client IP from `X-Forwarded-For` only via trusted proxies, read right-to-left.
- Access logs never contain query strings (OAuth codes, reset tokens).
- Secrets come from files (Docker secrets). Production refuses to boot without
  them. Envelope encryption (AES-256-GCM, key rotation, row binding) is ready
  for TOTP seeds and signing keys.
- Containers run read-only, non-root, with no capabilities. Postgres sits on an
  internal-only network. Probes and metrics listen on loopback only.
- Identity (Phase 1): Argon2id + pepper + NFKC, breached-password check,
  hashed server-side sessions in `__Host-` cookies, cookie-bound login flows,
  enumeration-resistant responses, layered rate limits, single-use emailed
  links in URL fragments, an encrypted email outbox, and an audit trail. See
  [docs/design/identity.md](docs/design/identity.md).
