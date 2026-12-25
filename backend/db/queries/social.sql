-- ===== identities =====

-- name: GetIdentity :one
SELECT * FROM user_identities WHERE provider = $1 AND subject = $2;

-- name: ListIdentities :many
SELECT * FROM user_identities WHERE user_id = $1 ORDER BY created_at;

-- name: CreateIdentity :one
INSERT INTO user_identities (user_id, provider, subject, email, email_verified, name, last_used_at)
VALUES ($1, $2, $3, $4, $5, $6, now())
RETURNING *;

-- name: TouchIdentity :exec
UPDATE user_identities SET last_used_at = now(), email = $2, email_verified = $3, name = $4 WHERE id = $1;

-- name: DeleteIdentity :one
DELETE FROM user_identities WHERE id = $1 AND user_id = $2 RETURNING provider;

-- name: GetLineSubject :one
SELECT subject FROM user_identities WHERE user_id = $1 AND provider = 'line';

-- name: CreateSocialUser :one
INSERT INTO users (email, email_verified_at, name, locale)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- Pending email registrations for an address a provider has verified: the
-- provider proved who owns the mailbox, and a pending row may have been made
-- by someone else to squat on it.
-- name: DeleteUnverifiedUserByEmail :execrows
DELETE FROM users WHERE email = $1 AND email_verified_at IS NULL;

-- ===== upstream authorization state =====

-- name: CreateSocialState :exec
INSERT INTO social_states (state_hash, provider, purpose, flow_id, session_id, nonce, code_verifier, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: TakeSocialState :one
DELETE FROM social_states WHERE state_hash = $1 AND expires_at > now() RETURNING *;

-- name: DeleteExpiredSocialStates :execrows
DELETE FROM social_states WHERE expires_at < $1;

-- ===== login flow =====

-- name: SetLoginFlowLink :exec
UPDATE login_flows
SET link_provider = $2, link_subject = $3, link_email = $4, link_email_verified = $5, link_name = $6
WHERE id = $1;

-- name: ClearLoginFlowLink :exec
UPDATE login_flows SET link_provider = NULL, link_subject = NULL, link_email = NULL, link_email_verified = false, link_name = ''
WHERE id = $1;

-- name: SetLoginFlowSocialStep :exec
UPDATE login_flows SET step = 'social', email = NULL, user_id = NULL WHERE id = $1;

-- name: ResetLoginFlowToIdentify :exec
UPDATE login_flows SET step = 'identify', email = NULL, user_id = NULL, failed_attempts = 0 WHERE id = $1;
