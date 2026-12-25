# Design: MFA and passkeys (Phase 3)

Code: `backend/internal/mfa` (factors, devices, alerts), `backend/internal/identity/login.go`
(the sign-in orchestrator), `backend/internal/api/account.go` (security center API),
`frontend/apps/portal/src/components/{login,security}`.

## Methods

| Method | First factor | Second factor | `amr` | Stored as |
|---|---|---|---|---|
| Password | ✓ | ✓ (only after an emailed code, see below) | `pwd` | Argon2id + pepper (Phase 1) |
| Passkey (WebAuthn, discoverable, user verification required) | ✓ (counts as MFA by itself) | ✓ | `hwk` (+ `mfa`) | public key + counters (`webauthn_credentials`); user handle = 32 random bytes |
| Authenticator app (TOTP, RFC 6238, SHA-1/6/30 s) | | ✓ | `otp` | seed envelope-encrypted with the KEK, bound to the user id |
| Email code (6 digits, 10 min) | ✓ | ✓ | `email` | HMAC digest on the flow (5 guesses per code) |
| Recovery code (10 × 50 bits, Crockford base32) | | ✓ (backup) | `recovery` | HMAC-SHA256 with a key derived from the pepper |

`email` and `recovery` are not registered RFC 8176 values. Applications should
check `mfa`, which is added whenever two distinct factors were used or a
passkey with user verification was used.

**Magic links are deliberately not offered.** A code is bound to the browser's
sign-in flow; a link opens wherever the mail client opens it (another device,
an in-app browser), and mail scanners prefetch links. The roadmap's "email OTP
/ magic link" is covered by the code.

## Sign-in flow

```
identify ──► password ─────────┐
   │   └──► email_code ────────┤ finishFactor:
   └──► passkey (or autofill) ─┤   two factors or a passkey ─────────────► session
                               │   account has a second factor, browser
                               │   not remembered ──► mfa ──► finishFactor
                               └   otherwise ─────────────────────────────► session
```

- Every first factor goes through `finishFactor`. That single function decides
  whether a second step is needed, so no endpoint can skip it. The flow's step
  is checked on every call (`flow_step_mismatch`).
- **A factor can't count twice.** The second-step methods exclude any factor
  already used. If that leaves nothing (an email-MFA account that signed in
  with an emailed code), the password is the second factor.
- **Remembered browsers** (`__Host-ca_device`, 400 days, digest only in
  `user_devices`) skip the second step for 30 days. Only a sign-in that
  completed MFA can mark a browser as remembered. The session's `amr` is
  honest: a remembered browser's sign-in is `["pwd"]`, so apps requiring MFA
  still step up.
- **Enumeration.** Asking for an email code for an unknown, unverified or
  rate-limited address moves the flow to `email_code` exactly as for a real
  one. The flow stores 32 random bytes as the "digest", so no input can ever
  match. What really happened is recorded in the audit log only.
- **Limits.** First factors use the Phase 1 limits. The second step allows 10
  attempts per account per 15 minutes; tripping that emails the owner ("your
  password was right but the second step kept failing"). A flow ends after 5
  failures. TOTP codes are single-use (`last_used_step`), with ±1 step of skew.

## Passkeys

- RP ID = public host; origin = public origin (exact). An IP-address host
  disables passkeys (WebAuthn forbids IP RP IDs) and `/api/meta` reports
  `passkeys: false`.
- Discoverable credentials are required, so passkeys work without a username.
  The login page also offers them in the email field's autofill (conditional
  mediation). Autofill starts only once the page knows there is no flow to
  resume, because starting a ceremony could otherwise replace an
  application's step-up flow.
- No attestation is requested (privacy; we don't restrict authenticator
  models). A sign-counter regression is treated as a cloned authenticator and
  refused.
- Challenges are single use: they're stored on the login flow, or in
  `webauthn_ceremonies` (bound to the session) for adding a passkey or
  confirming identity, and deleted as they're read.

## Security center (`/account`)

- **Sensitive changes need a recent sign-in or a confirmation within 5
  minutes:** adding a passkey, setting up or removing TOTP, toggling email
  codes, regenerating recovery codes, removing a passkey. Otherwise the API
  returns `403 reauthentication_required`; the portal shows "Confirm it's you"
  (password, passkey or TOTP) and retries. Confirming sets `sessions.reauth_at`;
  it doesn't change `auth_time`/`amr`, which describe the sign-in that apps see.
- Every change to how an account is protected emails the owner (security
  alert), and so does using a recovery code. The first sign-in from a new
  browser sends a new-device alert, except for the account's very first
  browser.
- The first second factor generates recovery codes, which are shown once.
  Removing the last factor deletes the recovery codes and forgets remembered
  browsers.

## Applications that require MFA

`authctl apps create … --require-mfa` (or `apps set-mfa <id> on`). At the
decision point, a session without `mfa`:
- `prompt=none` → `error=interaction_required`
- account has a second factor → a step-up flow for **that** session → the
  portal's second step → the session continues (same `sid`, new `auth_time`,
  `amr` gains the factor and `mfa`)
- no second factor yet → `/account?mfa_required=<request>`: a banner, setup,
  then "Continue to <app>".

## CSP notes

- Dialogs use the native `<dialog>` (`@ca/ui` Dialog). Radix Dialog's scroll
  lock injects a `<style>` element at runtime, which `style-src 'self'`
  blocks. The console's command palette used it before Phase 3.
- The TOTP QR code is rendered as an SVG `<path>` from `qrcode`'s module
  matrix (no `data:` URL, no injected markup).

## Verification

- `internal/app/mfa_integration_test.go`: TOTP (encrypted at rest, replay,
  window, skipping the step), recovery codes (single use, loose typing,
  alerts), remembered browsers (and forgetting them), the per-flow and
  per-account limits with the owner alert, reauthentication, passkeys with a
  virtual authenticator (registration, username-less sign-in, second step,
  phishing origin, unknown key, assertion replay, foreign delete), email
  codes (full-width digits, resend throttle, guesses, unknown-address
  indistinguishability), password as the second step after an email code,
  new-device alerts.
- `internal/app/oidc_integration_test.go`: an app requiring MFA: setup
  redirect, `interaction_required`, step-up, same session, `amr` in the ID
  token.
- `frontend/e2e/mfa.spec.ts` and the step-up journey in `oidc.spec.ts`: the
  same journeys in Chrome (passkeys through Chrome's virtual authenticator,
  real email through Mailpit), on the dev stack and the production image,
  with the CSP guard.

## Not in this phase

Per-role MFA policy and "admins must use passkeys" (Phases 5–6), `acr_values`,
user-visible device and session management (Phase 7), WebAuthn signals to tell
password managers about removed passkeys.
