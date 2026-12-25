# Integrating an application with Central Auth

Central Auth is a standard **OpenID Connect provider**. Use any certified OIDC
client library; you should not need custom code. This guide covers what is
specific to this provider.

## 1. Register the application

An operator registers it (the admin console arrives in Phase 6; until then use
`authctl`):

```bash
# Server-side web app (has a backend that can keep a secret)
authctl apps create --id clinic --name "Clinic" --type web \
  --redirect-uri https://clinic.example.com/auth/callback \
  --post-logout-uri https://clinic.example.com/ \
  --backchannel-uri https://clinic.example.com/auth/backchannel-logout \
  --refresh-tokens

# Browser-only SPA or mobile app (public client: no secret, PKCE only)
authctl apps create --id booking-spa --name "Booking" --type spa \
  --redirect-uri https://booking.example.com/callback
```

The client secret is printed **once**. Store it in your secret manager. To
rotate without downtime:
1. `authctl apps add-secret <id>` (the old secret keeps working).
2. Deploy the new secret.
3. `authctl apps revoke-secret <id> <old-secret-id> --confirm`.

Add `--consent` for third-party applications, so users see a consent screen.
Add `--require-mfa` (or later `authctl apps set-mfa <id> on`) if every user
of the application must have used a second factor. Sessions without one are
stepped up before your app gets a code, and users who have no second factor
yet are guided to set one up.

## 2. Configure your OIDC library

| Setting | Value |
|---|---|
| Issuer / discovery | `https://<id-host>` (metadata at `/.well-known/openid-configuration`) |
| Flow | Authorization code **with PKCE (S256)**. Required for every client. |
| Scopes | `openid` (required), `profile`, `email`, `offline_access` (refresh token; needs `--refresh-tokens`) |
| Client authentication | `client_secret_basic` (default) or `client_secret_post`; `none` for SPA/native |
| Response mode | `query` only. Implicit and hybrid flows are not supported. |
| Signing | RS256 by default. **Always fetch keys from `jwks_uri`**; keys rotate automatically. |

The authorization response includes `iss` (RFC 9207). Libraries that support
it will check it (mix-up attack defence).

### Endpoints

| | |
|---|---|
| authorization | `/oauth2/authorize` |
| token | `/oauth2/token` |
| userinfo | `/oauth2/userinfo` |
| JWKS | `/oauth2/jwks` |
| revocation | `/oauth2/revoke` |
| introspection | `/oauth2/introspect` (only for tokens issued to the calling client) |
| end session | `/oauth2/end_session` |

## 3. Tokens

**ID token** (for your app's session, never for calling APIs):
- `sub`: the user's stable id (a UUID). Use it as the user key; never use the email.
- `email`, `email_verified`, `name`, `locale`. **`email` can be absent**: accounts
  created with LINE usually have no email address.
- `line_user_id` (with `profile`) when the user has connected LINE, for the
  Messaging API.
- `auth_time`, `amr`, `sid` (needed for back-channel logout), `nonce`.
- `amr` lists how the user signed in: `pwd` (password), `hwk` (passkey),
  `otp` (authenticator app), `email` (emailed code), `recovery` (recovery code),
  `fed` (Google, Microsoft or LINE),
  plus **`mfa` when two factors or a passkey were used**. To require strong
  sign-in, check for `mfa`. Don't try to judge combinations yourself.
- Lifetime is 1 hour.

**Access token** is a JWT (15 minutes) your APIs can verify offline against
the JWKS. Check:
- the signature
- `iss` matches the issuer
- `exp` hasn't passed
- `client_id` / `aud` is your app (ignore tokens issued to other apps)

From Phase 5 it also carries your app's `roles` and `permissions`.

Revoked access tokens stop working at userinfo and introspection immediately.
APIs that verify offline will keep accepting them until they expire; that's
why access tokens are short-lived.

**Refresh token** (`offline_access`) is opaque and **rotated on every use**.
Store the new one each time. Presenting an old refresh token is treated as
theft: the whole token family is revoked and the user must sign in again.
Refresh tokens are tied to the user's sign-in session, so they die when the
user signs out.

## 4. Sign-in options

| Parameter | Effect |
|---|---|
| `prompt=none` | Silent SSO check. You get a code, or `error=login_required` / `consent_required` / `interaction_required` (your app requires MFA and the session hasn't done it). |
| `prompt=login` / `max_age=N` | Force a fresh sign-in (for example before a sensitive action). Check `auth_time`. |
| `prompt=consent` | Show the consent screen again. |
| `login_hint=email` | Prefills the email field. |
| `id_token_hint` | Continue only if the session belongs to that user. |

If a user denies consent, your redirect URI receives `error=access_denied`.

## 5. LINE LIFF apps

A LIFF app's backend can trade the user's LINE ID token for our tokens
instead of sending the user through the browser sign-in:

```bash
authctl apps create --id booking-liff --name "Booking (LIFF)" --type web \
  --redirect-uri https://booking.example.com/auth/callback --line-exchange --refresh-tokens
```

```
POST /oauth2/token   (HTTP Basic with the app's id and secret)
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<liff.getIDToken()>
subject_token_type=urn:ietf:params:oauth:token-type:id_token
```

The response has `access_token` (and `refresh_token`); call `/oauth2/userinfo`
for `sub`, `name` and `line_user_id`. New LINE users get an account
automatically. If the answer is `invalid_grant` with a description starting
`mfa_required`, the account (or your app) requires two-step verification:
send the user through the normal browser sign-in instead. Never do the
exchange from the LIFF page itself: it needs your secret.

## 6. Logout

**RP-initiated logout.** Redirect the browser to:

```
/oauth2/end_session?id_token_hint=<id token>&post_logout_redirect_uri=<registered>&state=<x>
```

With a valid `id_token_hint` for the current session, the user is signed out
immediately and returned to your URI with `state`. Without one, the user is
asked to confirm, so a malicious link can't sign people out.

**Back-channel logout.** Register `--backchannel-uri`. When a user's session
ends (sign-out anywhere, password reset, or an admin action), we POST
`logout_token=<JWT>` (form-encoded) to that URI. Your endpoint should:
1. Verify the JWT: signature via the JWKS, `iss`, `aud` = your client id, `typ` = `logout+jwt`, a recent `iat`.
2. Check that `events` contains `http://schemas.openid.net/event/backchannel-logout` and that there is no `nonce`.
3. End your sessions for the `sid` (or all sessions for `sub`), then return `200`.

Failed deliveries are retried with backoff.

## 7. Checklist

- [ ] PKCE S256 on every authorization request; validate `state` and `nonce`.
- [ ] Keys from `jwks_uri` (cached, with refetch on an unknown `kid`); never pin a key.
- [ ] Users identified by `sub`, not email (which may be absent).
- [ ] Refresh tokens: store the rotated token each time, and never share one across devices.
- [ ] Your redirect URIs are exact (no wildcards); `http` is allowed only for loopback in development.
- [ ] Back-channel logout endpoint implemented (recommended for every web app).
