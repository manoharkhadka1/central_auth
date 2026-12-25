# ADR-0001: zitadel/oidc as the OAuth/OIDC protocol core

**Status:** accepted (2026-12-25) · **Implemented in:** Phase 2

## Context
`auth_service` hand-rolled its OAuth/OIDC endpoints. Protocol code is where the
subtle, high-impact bugs live (code reuse, PKCE downgrade, redirect matching,
token confusion), and conformance has to be proven, not assumed.

## Decision
Use the `op` package of `github.com/zitadel/oidc/v3`, which is OpenID-certified
and actively released, behind our own `op.Storage` implementation on
PostgreSQL. The login UI hooks in through its login-URL redirect, driven by our
flow engine.

It already covers code flow + PKCE, refresh, client credentials, token exchange
(RFC 8693, which we use for LINE LIFF), device flow, introspection, revocation,
back-channel logout and RFC 9207. We disable implicit and hybrid flows.

## Consequences
- **PAR (RFC 9126) and DPoP (RFC 9449) are not provided.** We add them as
  extensions in Phase 8.
- A library upgrade can change behaviour. Pin versions and run the OpenID
  Conformance Suite in CI from Phase 2.
- Fallback: if the storage interface proves too constraining, the protocol layer
  can be replaced without touching the flow engine, sessions or the data model.
