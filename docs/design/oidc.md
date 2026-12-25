# Design: OpenID Connect provider (Phase 2)

Code: `backend/internal/oidcop` (adapter over zitadel/oidc `op`, see
[ADR-0001](../adr/0001-zitadel-oidc-protocol-core.md)). For application
developers see [../integration.md](../integration.md).

## Request lifecycle

```
RP ──► /oauth2/authorize ── zitadel validates client, redirect_uri (exact), scopes
          │                  CreateAuthRequest (ours): code flow only, query mode,
          │                  openid required, PKCE S256 required, scopes ⊆ registration
          ▼
       /oauth2/login?id=…   ◄── decision point (ours), re-entered after each step
          │  no/stale/wrong session → portal /login?auth_request   (prompt=none → login_required)
          │  consent needed         → portal /consent?auth_request (prompt=none → consent_required)
          │  denied                 → error=access_denied
          │  else: bind user + session + auth_time + amr to the request
          ▼
       /oauth2/authorize/callback?id=…   only from the session that authenticated it
          ▼
RP ◄── redirect_uri?code=…&state=…&iss=…   (RFC 9207)
RP ──► /oauth2/token (client auth + code_verifier) ──► ID token, JWT access token, refresh token
```

"Fresh enough" means `auth_time` is within `max_age` (`prompt=login` arrives as
`max_age=0`), or the sign-in happened **after** the request was created.
That's why the user was sent to log in, and it rules out redirect loops.

## Choices beyond the library defaults

| Library default | Our behaviour | Why |
|---|---|---|
| CORS with `AllowCredentials: true` for any origin | Any origin, **no credentials** | OAuth endpoints authenticate with client credentials or bearer tokens, never cookies |
| Discovery advertises implicit/hybrid, form_post/fragment, phone/address | Corrected document: `code`, `query`, our scopes and claims | Advertise only what is permitted |
| PKCE optional; `plain` accepted | S256 required per client (on by default; always for public clients); `plain` rejected | OAuth 2.1 / RFC 9700 |
| Auth request deleted after code exchange | Marked consumed and kept; a second redemption revokes the token family | RFC 6749 §4.1.2 |
| Callback accessible to anyone holding the request id | Bound to the authenticating browser session | Defence in depth |
| `end_session` signs out on any request | Immediate only with a valid `id_token_hint` for the current session; otherwise a same-origin confirmation | The legacy end_session was CSRF-able |

## Tokens

- **Codes**: AES-GCM-sealed auth request ids (key derived from the KEK with HKDF), single use, 60 s, stored as SHA-256.
- **Access tokens**: RS256/ES256 JWTs. The `jti` is recorded in `oidc_access_tokens` so userinfo and introspection honour revocation.
- **Refresh tokens**: `car_…`, opaque, SHA-256 at rest, rotated atomically on use. A family (one per code) is revoked as a whole on reuse, on `/revoke`, or when the session ends.
- **Session coupling**: tokens record their browser session. Ending a session revokes its tokens and queues back-channel logout, in the same transaction (`EndOIDCSessions`). If the **same user** re-authenticates in the same browser, the session continues (new bearer token, new `auth_time`, same `sid`), so step-up sign-in does not log the user out of their apps.

## Signing keys

`signing_keys` holds **next** (published, not yet signing), **active**, and
**retired** (published for verification) keys. Private keys are encrypted with
the KEK. The worker rotates every `AUTH_SIGNING_KEY_ROTATION` (90 d) and deletes
retired keys after `AUTH_SIGNING_KEY_RETENTION` (14 d). Servers reload the set
every minute. `authctl keys rotate --confirm` rotates immediately.

## Logout

- **RP-initiated**: see the table above.
- **Back-channel** (OIDC Back-Channel Logout 1.0): `logout+jwt` tokens with `iss`, `aud`, `iat`, `exp`, `jti`, `sub`, `sid`, `events`, signed with the active key. They are POSTed by the worker to each application the session signed in to (`oidc_session_clients`), with retries. The HTTP client never follows redirects.

## Verification

- `internal/app/oidc_integration_test.go`: an independent RP (coreos/go-oidc + x/oauth2), real TLS, real PostgreSQL. It covers:
  - discovery and JWKS; code + PKCE; ID token signature, nonce, at_hash and claims; JWT access token; userinfo
  - SSO and `prompt=none`; `prompt=login` / `max_age`; PKCE enforcement (missing, `plain`, wrong verifier)
  - unregistered redirect URIs and unknown clients never redirect
  - callback session binding; refresh rotation and reuse revoking the family; code replay revoking issued tokens
  - introspection (own client only, auth required) and RFC 7009 revocation
  - consent (required, remembered, denied); public SPA client
  - RP logout with hint, plus a back-channel token verified against the JWKS; logout without a hint needing confirmation
  - key rotation keeping old tokens verifiable
- `frontend/e2e/oidc.spec.ts`: the same journeys in Chrome, against both the dev stack and the production image (`make e2e-up`), with the CSP guard.
- **Not yet run: the official OpenID Conformance Suite.** It requires building the suite from source and a publicly reachable OP. Recommended against a staging deployment before production cutover (Phase 8/9).

## Not in this phase

PAR (RFC 9126) and DPoP (RFC 9449) are Phase 8. `private_key_jwt`, client
credentials for service accounts, and roles/permissions in tokens are Phase 5.
The admin UI for applications is Phase 6.
