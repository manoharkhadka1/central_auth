-- name: CreateLoginFlow :one
INSERT INTO login_flows (token_hash, step, return_to, ip, expires_at)
VALUES ($1, 'identify', $2, $3, $4)
RETURNING *;

-- name: GetOpenLoginFlow :one
SELECT * FROM login_flows
WHERE token_hash = $1
  AND completed_at IS NULL
  AND expires_at > now();

-- name: SetLoginFlowIdentity :one
UPDATE login_flows
SET email = $2, user_id = $3, step = 'password', failed_attempts = 0
WHERE id = $1
RETURNING *;

-- name: IncrementLoginFlowFailures :one
UPDATE login_flows
SET failed_attempts = failed_attempts + 1
WHERE id = $1
RETURNING failed_attempts;

-- name: CompleteLoginFlow :exec
UPDATE login_flows
SET step = 'done', completed_at = now()
WHERE id = $1;

-- name: DeleteExpiredLoginFlows :execrows
DELETE FROM login_flows WHERE expires_at < $1;

-- name: CreateStepUpFlow :one
INSERT INTO login_flows (token_hash, step, return_to, ip, expires_at, email, user_id, amr, stepup_session_id)
VALUES ($1, 'mfa', $2, $3, $4, $5, $6, $7, $8)
RETURNING *;

-- name: SetLoginFlowMFA :exec
UPDATE login_flows SET step = 'mfa', amr = $2, failed_attempts = 0, code_hash = NULL, code_attempts = 0
WHERE id = $1;

-- name: SetLoginFlowStep :exec
UPDATE login_flows SET step = $2 WHERE id = $1;

-- name: SetLoginFlowWebAuthn :exec
UPDATE login_flows SET webauthn_session = $2 WHERE id = $1;

-- name: SetLoginFlowCode :exec
UPDATE login_flows
SET code_hash = $2, code_expires_at = $3, code_attempts = 0, code_sent_at = now()
WHERE id = $1;

-- name: IncrementLoginFlowCodeAttempts :one
UPDATE login_flows SET code_attempts = code_attempts + 1 WHERE id = $1 RETURNING code_attempts;

-- name: ClearLoginFlowCode :exec
UPDATE login_flows SET code_hash = NULL, code_expires_at = NULL WHERE id = $1;

-- name: SetLoginFlowUser :exec
UPDATE login_flows SET user_id = $2, email = $3 WHERE id = $1;
