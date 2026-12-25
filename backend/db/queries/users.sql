-- name: CreateUser :one
INSERT INTO users (email, name, locale)
VALUES ($1, $2, $3)
RETURNING *;

-- name: GetUserByID :one
SELECT * FROM users WHERE id = $1;

-- name: GetUserByEmail :one
SELECT * FROM users WHERE email = $1;

-- name: MarkEmailVerified :one
UPDATE users
SET email_verified_at = COALESCE(email_verified_at, now())
WHERE id = $1
RETURNING *;

-- name: TouchLastLogin :exec
UPDATE users SET last_login_at = now() WHERE id = $1;

-- Accounts that never verified their address hold that email hostage, so they
-- are removed after a grace period (anti-squatting).
-- name: DeleteStaleUnverifiedUsers :execrows
-- Only abandoned email registrations: accounts without an email address (from
-- a provider) are never "unverified".
DELETE FROM users u
WHERE u.email IS NOT NULL
  AND u.email_verified_at IS NULL
  AND u.created_at < $1
  AND NOT EXISTS (SELECT 1 FROM user_identities i WHERE i.user_id = u.id);

-- name: UpsertPassword :exec
INSERT INTO password_credentials (user_id, hash)
VALUES ($1, $2)
ON CONFLICT (user_id) DO UPDATE SET hash = EXCLUDED.hash;

-- name: GetPasswordHash :one
SELECT hash FROM password_credentials WHERE user_id = $1;
