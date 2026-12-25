-- name: EnqueueEmail :exec
INSERT INTO email_outbox (id, template, to_address, locale, payload)
VALUES ($1, $2, $3, $4, $5);

-- Claim a batch with a lease: claimed rows are pushed into the future so other
-- workers skip them, and a worker that dies mid-send has its rows retried once
-- the lease runs out.
-- name: ClaimDueEmails :many
UPDATE email_outbox
SET attempts = attempts + 1,
    next_attempt_at = now() + interval '5 minutes'
WHERE id IN (
  SELECT o.id FROM email_outbox o
  WHERE o.status = 'pending' AND o.next_attempt_at <= now()
  ORDER BY o.next_attempt_at
  LIMIT $1
  FOR UPDATE SKIP LOCKED
)
RETURNING *;

-- name: MarkEmailSent :exec
UPDATE email_outbox
SET status = 'sent', sent_at = now(), payload = NULL, last_error = NULL
WHERE id = $1;

-- name: MarkEmailRetry :exec
UPDATE email_outbox
SET next_attempt_at = $2, last_error = $3
WHERE id = $1;

-- name: MarkEmailFailed :exec
UPDATE email_outbox
SET status = 'failed', payload = NULL, last_error = $2
WHERE id = $1;

-- name: DeleteOldEmails :execrows
DELETE FROM email_outbox
WHERE status IN ('sent', 'failed') AND created_at < $1;
