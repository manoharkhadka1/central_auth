-- Fixed-window counter: one statement, safe under concurrency.
-- name: HitRateLimit :one
INSERT INTO rate_limits (key, count, expires_at)
VALUES (sqlc.arg(key), 1, now() + make_interval(secs => sqlc.arg(window_seconds)::double precision))
ON CONFLICT (key) DO UPDATE SET
  count = CASE WHEN rate_limits.expires_at <= now() THEN 1 ELSE rate_limits.count + 1 END,
  expires_at = CASE WHEN rate_limits.expires_at <= now() THEN EXCLUDED.expires_at ELSE rate_limits.expires_at END
RETURNING count, expires_at;

-- name: DeleteExpiredRateLimits :execrows
DELETE FROM rate_limits WHERE expires_at < now();

-- name: InsertAuditEvent :exec
INSERT INTO audit_events (action, result, actor_user_id, subject_user_id, ip, user_agent, request_id, details)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- Privacy: the IP is kept only as long as the retention policy allows.
-- name: ForgetAuditIPs :execrows
UPDATE audit_events SET ip = NULL
WHERE ip IS NOT NULL AND occurred_at < $1;

-- name: ListAuditEventsForSubject :many
SELECT * FROM audit_events
WHERE subject_user_id = $1
ORDER BY occurred_at DESC
LIMIT $2;
