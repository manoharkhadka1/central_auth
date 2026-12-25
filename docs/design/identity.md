# Design: core identity (Phase 1)

How registration, sign-in, sessions, email verification and password reset
work, and why. The code lives in `backend/internal/{identity,password,session,flow,mail,ratelimit,audit}`.

## Data at rest

| Secret | Stored as | Why |
|---|---|---|
| Password | `Argon2id(HMAC-SHA256(pepper, NFKC(pw)), salt)`, PHC string with params and pepper id | Slow hash against offline cracking. The pepper (a Docker secret, not in the DB) means a stolen dump alone is useless. NFKC makes full-width/half-width IME input verify identically. |
| Session token (`cas_…`) | SHA-256 | 256 random bits, so a fast hash is enough. A DB dump yields no usable sessions. |
| Login-flow token (`caf_…`) | SHA-256 | Same. Binds the flow to one browser. |
| Verify / reset token (`cev_…` / `cpr_…`) | SHA-256, single use, bound to the address it was sent to | Same. Changing the email address invalidates any outstanding link. |
| Queued email payload | AES-256-GCM (envelope, KEK), bound to the outbox row id; **wiped after sending** | It contains live links until delivered. |
| Rate-limit keys | `rule:sha256(ip or email)` | The UNLOGGED counters table holds no raw personal data. |

Legacy bcrypt hashes from auth_service still verify (without pepper or NFKC, as
they were created). They are re-hashed to Argon2id on the next successful
login, and the re-hash is audited.

## Sign-in flow (server-side state machine)

```
POST /api/auth/login/identify {email}   → new flow (cookie __Host-ca_flow), step=password
POST /api/auth/login/password {password} → session (cookie __Host-ca_sid), flow done
```

- The SPA only renders the step the server says it is at (`GET /api/auth/flow`
  resumes after a reload). Phase 3 adds an `mfa` step between password and
  done, and no client can skip it.
- Flows expire after 15 minutes and are terminated after 5 wrong passwords.
- `return_to` is accepted only as a same-origin path. `//host`, `/\host`,
  schemes and CR/LF all fall back to `/account`.

## Enumeration resistance

| Operation | Unknown address | Known address |
|---|---|---|
| identify | 200, step=password | identical |
| password | 401 `invalid_credentials` after a dummy Argon2id | 401 for a wrong password; account state (unverified, suspended) is revealed **only after the password is proven** |
| register | 202, verification email | 202. The owner gets an "account exists" email (verified account) or a fresh link (pending). An existing row's password is never overwritten. |
| resend / reset request | 202, no email | 202, email |

Registration hashes the password **before** looking up the address, so every
branch costs one Argon2id. The real outcome (`unknown_user`, `bad_password`,
`pending_resent`, …) is written to the audit log, never to the client.

## Sessions

- `__Host-` cookie: Secure, HttpOnly, SameSite=Lax, Path=/, no Domain. A
  sibling subdomain can neither read nor set it.
- 7-day sliding idle timeout (written at most once a minute) and a 30-day
  absolute lifetime. Both are configurable.
- A new login rotates the session and revokes any previous session in that
  browser (no fixation). A password reset revokes **all** of the user's
  sessions. Logout revokes server-side and clears the cookie.

## Email links

Tokens travel in the URL **fragment** (`/verify-email#token=…`). Browsers never
send fragments to servers or in Referer headers, so tokens cannot reach access
logs, proxies or analytics. The SPA reads the token, removes it from the
address bar immediately, and POSTs it. Verification runs as a query keyed by
the token, so it can't be submitted twice.

A reset validates the new password **before** consuming the token, so a
rejected password does not burn the link. The consume step is an atomic
`UPDATE … WHERE consumed_at IS NULL RETURNING`, so of two concurrent
submissions exactly one wins.

## Rate limits (PostgreSQL, shared across replicas)

| Rule | Limit |
|---|---|
| login per IP | 60 / 15 min |
| login per IP+account | 8 / 15 min (tightest) |
| login per account | 20 / 15 min. The first trip emails the owner a lock notice. |
| identify per IP | 60 / 15 min |
| register per IP | 10 / h |
| emails per IP / per address | 10 / h, 3 / h (per-address is silent: it must not reveal existence) |
| token submissions per IP | 30 / 15 min |

IP+account is checked before account, so one attacker exhausts their own
budget long before they can lock the real user out. A distributed attack still
hits the per-account rule. 429 responses carry `Retry-After`.
`AUTH_RATE_LIMIT_MULTIPLIER` (dev and e2e only; config refuses anything other
than 1 in production) scales every rule.

## Password policy (NIST SP 800-63B-4)

12–128 code points after NFKC, any characters, no composition rules, no
expiry. The password may not contain the email local part or the name (4+
characters). It is checked against Pwned Passwords via k-anonymity (5-char
SHA-1 prefix, padded responses). This **fails open** if the API is down; set
`AUTH_HIBP_URL=` to disable it. Inputs over 512 bytes are rejected before any
hashing. Argon2id evaluations are bounded by a semaphore, so a login burst
queues instead of exhausting memory.

## Email delivery

Transactional outbox: rows are written in the same DB transaction as the
change that causes them, so an email is sent if and only if the change
committed. The worker claims batches with `FOR UPDATE SKIP LOCKED` and a
5-minute lease, and retries with exponential backoff (30 s up to 1 h, 8
attempts). Drivers:
- `smtp` (Mailpit in dev; TLS required in production)
- `http` (the legacy auth_service email API)
- `log` (metadata only, never bodies; refused in production)

## Retention (worker jobs)

| Data | Kept |
|---|---|
| expired flows | 1 h |
| dead sessions, used/expired tokens | 7 days |
| sent/failed outbox rows | 30 days (payload already wiped) |
| never-verified accounts | 7 days (anti-squatting) |
| audit IPs | nulled after 90 days |

## Audit events

`user.registered`, `user.registration_existing`, `user.email_verified`,
`user.verification_resent`, `auth.login.succeeded`, `auth.login.failed`
(with the hidden `reason`), `auth.login.rate_limited`, `auth.logout`,
`auth.password_reset.requested`, `auth.password_reset.completed`,
`auth.password.rehashed`. Each row records IP, user agent and request id.
Writes never fail a user request, but failures are logged loudly.
