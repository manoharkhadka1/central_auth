# Design: social sign-in (Phase 4)

Code: `backend/internal/social` (provider client), `backend/internal/identity/social.go`
(what a provider sign-in means), `backend/internal/oidcop/exchange.go` (LINE LIFF
token exchange), `backend/internal/testutil/mockidp` + `cmd/mockidp` (fake providers).

## Providers

| | Google | Microsoft | LINE |
|---|---|---|---|
| Config | `AUTH_GOOGLE_CLIENT_ID/_SECRET` | `AUTH_MICROSOFT_CLIENT_ID/_SECRET`, `AUTH_MICROSOFT_TENANT` (default `common`) | `AUTH_LINE_CHANNEL_ID/_SECRET` |
| Redirect URI to register | `https://<id-host>/auth/social/google/callback` | `…/microsoft/callback` | `…/line/callback` |
| Account key (`user_identities.subject`) | `sub` | `oid` (stable across apps; `sub` is per app) | `sub` (= LINE user id) |
| Email trusted? | only with `email_verified: true` | **never** (tenant admins can set any address) | **never** (verification not asserted; usually absent) |
| ID token check | RS256, JWKS | RS256, JWKS; multi-tenant `iss` must equal the discovery template with the token's own `tid` | HS256 with the channel secret (web), ES256 via JWKS (LIFF) |

Every sign-in is authorization code + PKCE (S256) + nonce. Discovery is fetched
lazily (a provider outage never stops the server; it is retried on the next
use), the HTTP client has a 10 s timeout and doesn't follow redirects.
`AUTH_*_ISSUER` overrides a provider's issuer for tests and local development;
production config refuses it.

## What a provider sign-in means

```
known identity (provider, subject) ─────────────────────► that account
verified email = verified account ──► sign in to it once ─► linked, then that account
verified email, no account (or only an unverified registration) ─► new account owning the address
no verified email ──► "Create an account" | "Sign in to connect" (same question whether or not one exists)
```

- **Never by an unverified email.** Linking by an address the provider didn't
  verify (Microsoft, LINE) would let anyone who can put your address on a
  provider account into yours. Such addresses are not even stored on the
  account (`users.email` stays NULL), so they can't be used to squat on an
  address either.
- **Proof of ownership.** If the provider verified the email and an account
  already has it, the provider alone doesn't open the account. The owner signs
  in once (password, code, passkey, plus their second step), and the identity
  is linked as that sign-in completes. A pending *unverified* registration for
  the address is deleted: the provider proved who owns the mailbox, and the
  pending row may be a squatter's.
- **One factor.** A provider sign-in is `amr: ["fed"]`. Accounts with two-step
  verification still get their second step, and apps that require MFA still
  step up. We can't know how the provider authenticated the user.
- **Login CSRF.** The `state` is single use and bound to the browser's sign-in
  flow cookie (or, when connecting from the account page, to the session). A
  callback completed in another browser fails with `social_expired`.
- **Shared computers.** A flow carrying a pending link is reused only when the
  page shows the link and says so (`continue_link`); "Don't connect" drops it.
  The account owner is emailed whenever an identity is connected or
  disconnected.
- **Email-less accounts** (mostly LINE): no `email` claims in tokens; security
  emails are skipped; they are never purged as "unverified registrations".
  Adding an email address comes with Phase 7's account portal.
- **Disconnecting** needs a recent sign-in, and is refused if it would leave no
  way to sign in (no password, passkey, verified email or other identity).

## LINE LIFF: token exchange (RFC 8693)

A LIFF app's **backend** (a confidential client registered with
`authctl apps create … --type web --line-exchange`) posts to `/oauth2/token`:

```
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<liff.getIDToken()>
subject_token_type=urn:ietf:params:oauth:token-type:id_token
(client authentication: its secret)
```

and receives an access token (and a refresh token if the app has
`--refresh-tokens`). The LINE token's audience must be our channel. A new LINE
user gets an account (as "Create an account" would; refused if registration is
closed). Each exchange opens a session, so "sign out everywhere" and
back-channel logout end its tokens like any other.

Refused (`invalid_grant`, description starts with `mfa_required`) when the app
requires MFA or the account has a second factor: the LIFF app then sends the
user through the normal browser sign-in. The legacy `/auth/line/id-token`
skipped MFA entirely.

Not accepted: public clients, `offline_access`, actor tokens, our own tokens as
subjects, `requested_token_type=id_token`. Read the user from `/oauth2/userinfo`
(`sub`, `name`, `line_user_id`).

## Compatibility with the legacy service

- `line_user_id` is in ID tokens and userinfo (`profile` scope) when the account
  has LINE, as before.
- Legacy LINE accounts without an email have a synthetic `line_<id>@line.local`
  address; the Phase 9 importer maps those to NULL.
- Legacy keyed Microsoft identities by the Graph `/me` `id`. For work accounts
  that equals `oid`; for personal Microsoft accounts it differs, so those links
  need mapping during import (Phase 9).
- The legacy LIFF endpoint (`POST /auth/line/id-token`, JSON) becomes a Phase 9
  compatibility endpoint over the token exchange.

## Testing without real providers

`mockidp` imitates each provider's quirks (Microsoft's `{tenantid}` issuer
template and `oid`/`tid`, LINE's HS256/ES256 tokens), and checks what a real
provider checks (client secret, exact `redirect_uri`, PKCE, single-use codes).
- `internal/social/provider_test.go`: the provider client against it, including
  wrong nonce/PKCE and a LIFF token for another channel.
- `internal/app/social_integration_test.go`: every branch above, including
  login CSRF and state replay, shared-computer link drop, squatter replacement,
  suspended accounts, connect/disconnect, last-method protection, and the
  email-less purge exemption.
- `internal/app/liff_integration_test.go`: the token exchange.
- `frontend/e2e/social.spec.ts` (+ an app sign-in in `oidc.spec.ts`): real
  browser round trips through `https://idp.id.localhost` (the `mockidp` service
  in `make dev` and `make up`).

Before production, each real provider still needs a manual check with real
credentials: app registration, redirect URIs, and for LINE the email permission.
