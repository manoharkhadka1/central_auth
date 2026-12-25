-- name: CreateOneTimeToken :exec
INSERT INTO one_time_tokens (purpose, token_hash, user_id, email, expires_at)
VALUES ($1, $2, $3, $4, $5);

-- Read without consuming (to validate input before spending the token).
-- name: GetUsableOneTimeToken :one
SELECT * FROM one_time_tokens
WHERE purpose = $1
  AND token_hash = $2
  AND consumed_at IS NULL
  AND expires_at > now();

-- Atomic single use: of two concurrent requests, exactly one gets a row.
-- name: ConsumeOneTimeToken :one
UPDATE one_time_tokens
SET consumed_at = now()
WHERE purpose = $1
  AND token_hash = $2
  AND consumed_at IS NULL
  AND expires_at > now()
RETURNING *;

-- Issuing a new link retires every earlier one for the same purpose.
-- name: RetireOneTimeTokens :exec
UPDATE one_time_tokens
SET consumed_at = now()
WHERE user_id = $1
  AND purpose = $2
  AND consumed_at IS NULL;

-- name: DeleteOldOneTimeTokens :execrows
DELETE FROM one_time_tokens WHERE expires_at < $1;
