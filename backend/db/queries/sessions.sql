-- name: CreateSession :one
INSERT INTO sessions (token_hash, user_id, kind, amr, auth_time, ip, user_agent, idle_expires_at, absolute_expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING *;

-- name: GetActiveSession :one
SELECT sqlc.embed(s), sqlc.embed(u)
FROM sessions s
JOIN users u ON u.id = s.user_id
WHERE s.token_hash = $1
  AND s.kind = $2
  AND s.revoked_at IS NULL
  AND s.idle_expires_at > now()
  AND s.absolute_expires_at > now();

-- Sliding idle expiry, never past the absolute expiry.
-- name: TouchSession :exec
UPDATE sessions
SET last_seen_at = now(),
    idle_expires_at = LEAST(sqlc.arg(idle_expires_at)::timestamptz, absolute_expires_at)
WHERE id = sqlc.arg(id);

-- name: RevokeSession :many
UPDATE sessions
SET revoked_at = now(), revoke_reason = $2
WHERE id = $1 AND revoked_at IS NULL
RETURNING id;

-- name: RevokeUserSessions :many
UPDATE sessions
SET revoked_at = now(), revoke_reason = $2
WHERE user_id = $1 AND revoked_at IS NULL
RETURNING id;

-- Consequences of sessions ending, in one statement: every OIDC token issued
-- in those sessions is revoked, and each application they signed in to that
-- registered a back-channel logout URI gets a notification queued.
-- name: EndOIDCSessions :exec
WITH revoked_rt AS (
  UPDATE oidc_refresh_tokens SET revoked_at = now()
  WHERE session_id = ANY(sqlc.arg(session_ids)::uuid[]) AND revoked_at IS NULL
), revoked_at AS (
  UPDATE oidc_access_tokens SET revoked_at = now()
  WHERE session_id = ANY(sqlc.arg(session_ids)::uuid[]) AND revoked_at IS NULL
)
INSERT INTO backchannel_logouts (client_id, user_id, session_id)
SELECT sc.client_id, s.user_id, sc.session_id
FROM oidc_session_clients sc
JOIN sessions s ON s.id = sc.session_id
JOIN oauth_clients c ON c.id = sc.client_id
WHERE sc.session_id = ANY(sqlc.arg(session_ids)::uuid[])
  AND c.backchannel_logout_uri IS NOT NULL
  AND c.status = 'active';

-- name: DeleteDeadSessions :execrows
DELETE FROM sessions
WHERE absolute_expires_at < $1
   OR revoked_at < $1;

-- Re-authentication of the same user in the same browser: the session (and so
-- its OIDC "sid", tokens and app links) continues, but the bearer token is
-- replaced (no fixation) and auth_time moves forward.
-- name: ReauthenticateSession :one
UPDATE sessions
SET token_hash = $2, amr = $3, auth_time = now(), last_seen_at = now(),
    ip = $4, user_agent = $5, idle_expires_at = $6, absolute_expires_at = $7
WHERE id = $1 AND revoked_at IS NULL
RETURNING *;
