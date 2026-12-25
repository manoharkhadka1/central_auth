# Central Auth: plan and roadmap

The agreed plan for replacing `auth_service`. Architectural decisions are
recorded as ADRs in [adr/](adr/).

## Goals

1. **Secure by default.** OAuth 2.1 / RFC 9700, OWASP ASVS L2, phishing-resistant MFA (required for admins).
2. **Modern UX.** Passkey-first, identifier-first login. A distinct aurora/glass design. Japanese default, English second.
3. **Real authorization.** Per-app roles and permissions, delegated app admins, time-bound grants.
4. **Drop-in replacement.** Preserve user IDs (`sub`), migrate all data, compatibility layer for clinic / gym / fudousan.
5. **Operable.** Semantic audit trail, metrics, key rotation, backups, reproducible images.

## Weaknesses of auth_service this design fixes

| Area | auth_service | Central Auth |
|---|---|---|
| Sessions | Stateless HMAC cookie + per-user "valid after" cutoff | Server-side sessions (hashed IDs), list/revoke per device, idle + absolute TTL |
| Access tokens | One never-rotated RSA key, no `aud` | RFC 9068 tokens with `aud`, automatic key rotation, keys encrypted at rest |
| Token storage | Auth codes and refresh tokens in plaintext | SHA-256 digests only |
| PKCE | Optional | Required (S256) for every client |
| Passwords | bcrypt cost 10, min 8, no breach check | Argon2id + pepper, 12–128 chars, HIBP k-anonymity check, transparent re-hash |
| MFA | Email codes only | Passkeys, TOTP, email OTP, recovery codes, step-up |
| Permissions | One free-form `role` string per app, one admin tier, global API key | Roles + permissions per app, console RBAC, delegated admins, client-credentials service accounts |
| Rate limiting | In-memory, per IP | Postgres-backed, per IP + per account + combined |
| Audit | HTTP request log | Hash-chained semantic audit events |
| Headers | CSP `frame-ancestors` only | Strict CSP, Trusted Types, full header set |
| Ops | Committed `dist/`, destructive unguarded seed, silently skipping tests | Built in Docker, guarded CLI, build-tagged integration tests |

## Architecture

A modular monolith: one Go binary (`authd`) and one image, run as `serve`
(public :8080, admin :8081, internal :9090 on loopback) and `worker`
(background jobs). PostgreSQL is the only stateful dependency
([ADR-0002](adr/0002-modular-monolith-postgres-only.md)). The admin console signs in through the
public OIDC flow ([ADR-0003](adr/0003-console-signs-in-via-oidc.md)).

## Security design (summary)

- **Login flow engine.** Server-side state machine (identify → authenticate → MFA → consent → complete); the SPA only renders the current step.
- **Methods.** Password (Argon2id + pepper, HIBP), passkeys (passwordless and as a second factor, conditional UI), TOTP (encrypted, replay-protected), email OTP / magic link, Google / Microsoft / LINE (verified-email-only linking, proof of ownership), LINE LIFF via RFC 8693 token exchange, recovery codes.
- **MFA policy.** Global → per app → per role. Admins require passkeys. `amr` / `acr` / `auth_time` in ID tokens; `acr_values` and `max_age` honoured; step-up (re-auth within 5 minutes) for sensitive actions.
- **Sessions.** `__Host-` cookies, rotation on login and privilege change, user sessions 7d idle / 30d absolute, admin 30m / 8h, revoke triggers back-channel logout.
- **OAuth / OIDC.** Code + PKCE only, exact redirect match, RFC 9207 `iss`, 60s single-use hashed codes, rotating refresh-token families with reuse detection, DPoP and PAR (Phase 8), `private_key_jwt`, two active client secrets for rotation, introspection/revocation, RP-initiated logout with confirmation, back-channel logout.
- **Abuse.** Rate limits shared across replicas, progressive delay then temporary lock with notification, enumeration-resistant responses with matched timing, optional Turnstile.
- **Web.** Strict CSP and Trusted Types, HSTS, COOP/CORP, Permissions-Policy, `Sec-Fetch-Site` CSRF protection, no tokens in browser storage.
- **Audit.** Append-only, hash-chained, monthly partitions, IP minimisation after N days.

## Authorization model

```
Application ──< Permission              (clinic: appointments:read, …)
     └──< Role ──< RolePermission       (clinic: receptionist, doctor, admin)
User ──< UserRole (app, role, granted_by, expires_at?)
  └──< GroupMember ── Group ──< GroupRole
```

Access tokens for `aud=<app>` carry that app's `roles` and `permissions` only.
`POST /api/v1/authz/check` handles large permission sets. Per-app custom
attributes are validated by JSON Schema. The admin console is itself an
application in this model (super_admin, admin, support, auditor, delegated app
admin). Signed webhooks use an outbox.

## Phases

| # | Phase | Scope | Exit criteria | Status |
|---|---|---|---|---|
| 0 | Foundations | Repo, Docker dev and prod, config, DB and migrations, sqlc, OpenAPI pipeline, CI, design system, styled Portal/Console shells | Stack runs; styled shells; zero CSP violations | ✅ Done |
| 1 | Core identity | Users, Argon2id + HIBP, flow engine, server-side sessions, register, verify email, forgot/reset password, email delivery (Mailpit in dev), purge jobs | Playwright: register → verify → login → logout | ✅ Done ([design](design/identity.md)) |
| 2 | OIDC provider | zitadel/oidc OP, applications, code + PKCE, tokens, key rotation, consent, userinfo, introspect/revoke, RP-initiated + back-channel logout | OpenID Conformance Suite (Basic OP) passes | ✅ Done ([design](design/oidc.md)): independent-RP suite + browser e2e pass; official suite still to run against staging |
| 3 | MFA and passkeys | WebAuthn, TOTP, email OTP / magic link, recovery codes, step-up, trusted devices, new-device alerts | Passkey e2e with a virtual authenticator | ✅ Done ([design](design/mfa.md)): email codes instead of magic links (see design) |
| 4 | Social login | Google, Microsoft, LINE, LIFF token exchange, safe linking | | ✅ Done ([design](design/social.md)): tested against mock providers; real-provider check pending credentials |
| 5 | Authorization | Permissions, roles, assignments, groups, token claims, check API, delegated admins, webhooks | | ⏭ Next |
| 6 | Admin console | Dashboard metrics, users, apps, permission matrix, sessions, audit, keys, settings | | |
| 7 | Account portal | Security centre, devices, connected apps, activity, export and deletion | | |
| 8 | Hardening | Hash-chained audit, enforce Trusted Types, PAR/DPoP, load test, ASVS L2 review | | |
| 9 | Migration | `authctl import-legacy`, compatibility endpoints, staged cutover, rollback drill | clinic, gym and fudousan work unchanged | |

## Migrating from auth_service (Phase 9)

The importer is idempotent, has a dry-run mode, and only ever **reads** the old
database.
- Users keep their UUIDs.
- bcrypt hashes are re-hashed to Argon2id on next login.
- Social identities, `line_user_id`, phone numbers and email-2FA carry over, as do backup codes.
- Synthetic `line_<id>@line.local` emails become NULL (accounts without an email). Microsoft identities of personal accounts were keyed by the Graph id, which differs from `oid`: map them (see [design/social.md](design/social.md)).
- `POST /auth/line/id-token` becomes a compatibility endpoint over the RFC 8693 token exchange (which, unlike the legacy one, refuses accounts with MFA).
- Clients keep their IDs and old secrets, flagged for rotation.
- `client_roles` / `client_user_claims.role` map to roles and user_roles.
- `super_admin` becomes console super_admin and must enrol a passkey on first login.

The old RSA key is published in the JWKS as a legacy key, and legacy-shaped
tokens are issued until each client moves to the new shape. Cutover moves the
Caddy routes, with confirmation at that time. The old stack is stopped but kept
intact for rollback.
