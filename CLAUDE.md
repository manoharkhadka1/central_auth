# Central Auth — notes for agents and contributors

This is a new system built from scratch. `/var/www/auth_service` is the legacy
service it replaces. **Never modify the legacy service.** Read it only for
compatibility research. The Phase 9 importer only ever reads its database.

Plan and status: `docs/ROADMAP.md`. Decisions: `docs/adr/`.

## Commands
- `make dev` runs the dev stack (air + Vite + Mailpit + mock Google/Microsoft/LINE) at https://id.localhost and https://idadmin.localhost.
- `make check` runs lint + unit tests. `make test-integration` runs real-PostgreSQL tests (needs Docker).
- `make up && make smoke` runs the production image locally, then headless-Chrome CSP/render checks.
- `make gen` regenerates code after editing `backend/api/*.yaml` or `backend/db/queries/*.sql`.
- `make e2e` runs the Playwright journeys against the running stack (system Chrome, real email via Mailpit). Every test has an automatic CSP guard. Run it against `make up` to exercise the real CSP.

## Rules that are easy to break
- **Migrations:** add a new `backend/db/migrations/000NN_*.sql`. Never edit an applied one; fix forward. PKs are `uuid DEFAULT uuidv7()`, times are `timestamptz`, `updated_at` comes from the `set_updated_at()` trigger.
- **Bearer secrets** (session IDs, codes, refresh tokens, reset links) are stored only as `token.Hash()` digests. Secrets at rest (TOTP seeds, private keys) go through `crypto/envelope` with row-binding associated data.
- **Generated code** (`internal/store/dbgen`, `internal/api/*api`, `frontend/packages/api/src/gen`) is committed. Regenerate it, never hand-edit it. CI fails on drift.
- **The API contract comes first:** change the OpenAPI spec, run `make gen`, then implement the strict interface.
- **CSP:** no inline scripts or styles, no `dangerouslySetInnerHTML`, no `data:` fonts. Anything that injects a `<style>` tag at runtime will be blocked in production. Verify with `make smoke`, because the Vite dev server does not apply the Go CSP.
- **No tokens in browser storage.** Only `packages/ui/src/lib/prefs.ts` may write localStorage, for theme and language only.
- **Logs:** never log query strings, passwords, tokens or secret values. `httpx.AccessLog` already omits the query.
- **Hosts:** the public and admin servers answer only their own Host (421 otherwise). Never build URLs from the request Host; use `cfg.PublicURL` / `cfg.AdminURL`.
- **authctl:** destructive commands need `--confirm`, and in production also `--i-know-this-is-prod`. New commands must follow the same guard.
- **Integration tests** use the `integration` build tag. They never auto-skip.
- **Enumeration:** responses about an email address (identify, register, resend, reset request) must not reveal whether an account exists. Put the real outcome in the audit log. Reveal account state only after the password is proven.
- **API errors:** return `*apperr.Error` with a stable code (add it to `packages/i18n` errors and `apps/portal/src/lib/errors.ts`). Never put internals in `Detail`.
- **Zod** runs in `jitless` mode (`apps/portal/src/lib/zod-config.ts`, imported first). Its JIT uses `new Function`, which the CSP blocks.
- **Rate limits** live in `internal/ratelimit`. `AUTH_RATE_LIMIT_MULTIPLIER` is for dev and e2e only; production config refuses it.
- **Test passwords** must not contain the email local part or the name; the policy rejects them, which is correct.
- **OIDC:** protocol work goes through `internal/oidcop` (zitadel/oidc adapter). The only place a request becomes authenticated is the decision point `handleLogin` (`/oauth2/login`); the SPA never decides that. Library defaults are overridden on purpose (CORS credentials, discovery contents, PKCE, logout CSRF). Read `docs/design/oidc.md` before changing any of them.
- **Ending sessions** must go through `session.Manager` (`Revoke`/`RevokeAll`), which also revokes OIDC tokens and queues back-channel logouts in the same transaction. Never `UPDATE sessions` directly. Same-user re-login uses `Reauthenticate` (the session continues).
- **App registrations** (`oidcop.Apps`) are secure by default: PKCE is required unless `DisablePKCE` is set, redirect URIs are exact, and `http` is allowed only for loopback outside production.
- **Sign-in steps** all end in `identity.finishFactor`, which alone decides whether a second step is needed. Don't add a path that opens a session any other way. A factor never counts twice; `amr` stays honest (a remembered browser is just `pwd`).
- **Sensitive account changes** (adding/removing factors, recovery codes) call `identity.RequireRecent`: a sign-in or "confirm it's you" within 5 minutes, otherwise `reauthentication_required`. The portal's `useSensitive()` retries after confirming.
- **Dialogs** use `@ca/ui` `Dialog` (native `<dialog>`). Don't reintroduce Radix Dialog or anything built on `react-remove-scroll`: it injects `<style>` at runtime, which the CSP blocks. The same applies to any library that writes `<style>` tags.
- **Every change to how an account is protected** emails the owner (`mfa.Service.event`). Keep it that way for new factors.
- **Social sign-in** never links or stores an email the provider didn't verify (Microsoft and LINE never count as verified). A verified match still requires signing in to the existing account. Accounts can have no email (`users.email` NULL): use `mail.Addr`, and don't assume an address exists.
- **Provider tests** use `internal/testutil/mockidp` (also the `mockidp` service at https://idp.id.localhost). Never point tests at real providers.
- **i18n:** every UI string lives in `packages/i18n/src/locales/{en,ja}.ts`. The `ja` dictionary is typed against `en`, so a missing key fails the build.
