# ADR-0002: Modular monolith, PostgreSQL as the only stateful dependency

**Status:** accepted (2026-12-25)

## Decision
- One Go binary and one image, run as `authd serve` (HTTP) and `authd worker`
  (jobs). Package boundaries inside `internal/` keep modules separable.
- No Redis. PostgreSQL holds sessions, flows, rate-limit counters (an UNLOGGED
  table, where losing counters on a crash is acceptable) and the job/outbox
  queue (`FOR UPDATE SKIP LOCKED`). Cluster-wide job exclusion uses advisory
  locks.
- Migrations run as a one-shot `authctl migrate up` service before
  `authd` and `worker` start in production, under goose's advisory-lock
  session locker. In development, `authd` migrates on boot.

## Why
The expected scale (a handful of first-party apps, thousands to tens of
thousands of users) is far below what PostgreSQL handles here. Each extra
stateful service adds backups, failover, secrets and an attack surface.

## Revisit when
Rate-limit or session write volume measurably loads the primary. The
`ratelimit` and `session` packages (Phases 1 and 8) will sit behind
interfaces so Valkey can be dropped in.
