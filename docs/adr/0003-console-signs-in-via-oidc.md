# ADR-0003: The admin console signs in through the public OIDC flow

**Status:** accepted (2026-12-25) · **Implemented in:** Phase 6

## Decision
The admin host serves no login pages. The console backend is a confidential
OIDC client of this same service. It redirects to the public host with
`acr_values` that require phishing-resistant MFA, exchanges the code
server-side, and mints its own short-lived `__Host-` admin session on the admin
origin (30 min idle / 8 h absolute). Console permissions come from the
console's roles in the authorization model.

## Why
- Admins go through exactly the same hardened login path as everyone else
  (rate limits, passkeys, audit), instead of a second, less-tested
  implementation.
- The admin origin's attack surface is just the console and its API.
- Admin sessions never share a cookie or origin with user sessions.

## Consequences
- A broken public login also blocks admins. Mitigation: a documented
  break-glass account (offline hardware key) and `authctl` for emergency
  operations.
- Edge IP allowlisting of the admin host stays available as defence in depth
  (see `compose.prod.yml`).
