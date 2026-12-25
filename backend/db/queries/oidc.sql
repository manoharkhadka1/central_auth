-- ===== clients =====

-- name: CreateClient :one
INSERT INTO oauth_clients (id, name, description, logo_url, homepage_url, app_type, auth_method,
  redirect_uris, post_logout_redirect_uris, backchannel_logout_uri, grant_types, allowed_scopes,
  require_consent, require_pkce, access_token_ttl_seconds, id_token_ttl_seconds, refresh_token_ttl_seconds)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
RETURNING *;

-- name: GetClient :one
SELECT * FROM oauth_clients WHERE id = $1;

-- name: ListClients :many
SELECT * FROM oauth_clients ORDER BY created_at;

-- name: UpdateClientURIs :one
UPDATE oauth_clients
SET redirect_uris = $2, post_logout_redirect_uris = $3, backchannel_logout_uri = $4
WHERE id = $1
RETURNING *;

-- name: SetClientStatus :exec
UPDATE oauth_clients SET status = $2 WHERE id = $1;

-- name: SetClientRequirePKCE :exec
UPDATE oauth_clients SET require_pkce = $2 WHERE id = $1;

-- name: DeleteClient :execrows
DELETE FROM oauth_clients WHERE id = $1;

-- name: AddClientSecret :one
INSERT INTO oauth_client_secrets (client_id, secret_hash, label, expires_at)
VALUES ($1, $2, $3, $4)
RETURNING id, created_at;

-- name: ListActiveClientSecretHashes :many
SELECT id, secret_hash FROM oauth_client_secrets
WHERE client_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now());

-- name: ListClientSecrets :many
SELECT id, label, created_at, expires_at, last_used_at, revoked_at FROM oauth_client_secrets
WHERE client_id = $1 ORDER BY created_at;

-- name: TouchClientSecret :exec
UPDATE oauth_client_secrets SET last_used_at = now() WHERE id = $1;

-- name: RevokeClientSecret :execrows
UPDATE oauth_client_secrets SET revoked_at = now() WHERE id = $1 AND client_id = $2 AND revoked_at IS NULL;

-- ===== authorization requests =====

-- name: CreateAuthRequest :one
INSERT INTO oidc_auth_requests (id, client_id, redirect_uri, scopes, state, nonce, response_type, response_mode,
  code_challenge, code_challenge_method, prompt, max_age, ui_locales, login_hint, hint_subject, acr_values, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
RETURNING *;

-- name: GetAuthRequest :one
SELECT * FROM oidc_auth_requests WHERE id = $1 AND expires_at > now();

-- name: CompleteAuthRequest :one
UPDATE oidc_auth_requests
SET user_id = $2, session_id = $3, auth_time = $4, amr = $5, done = true
WHERE id = $1 AND expires_at > now() AND consumed_at IS NULL AND NOT denied
RETURNING *;

-- name: SetAuthRequestConsent :exec
UPDATE oidc_auth_requests SET consent_given = $2, denied = $3
WHERE id = $1 AND expires_at > now() AND NOT done;

-- name: SaveAuthCode :exec
UPDATE oidc_auth_requests
SET code_hash = $2, expires_at = LEAST(expires_at, now() + interval '60 seconds')
WHERE id = $1 AND done AND code_hash IS NULL;

-- name: GetAuthRequestByCode :one
SELECT * FROM oidc_auth_requests WHERE code_hash = $1;

-- name: ConsumeAuthRequest :execrows
UPDATE oidc_auth_requests SET consumed_at = now() WHERE id = $1 AND consumed_at IS NULL;

-- name: DeleteExpiredAuthRequests :execrows
DELETE FROM oidc_auth_requests WHERE expires_at < $1;

-- ===== consent =====

-- name: GetGrant :one
SELECT * FROM oidc_grants WHERE user_id = $1 AND client_id = $2;

-- name: UpsertGrant :exec
INSERT INTO oidc_grants (user_id, client_id, scopes)
VALUES ($1, $2, $3)
ON CONFLICT (user_id, client_id) DO UPDATE
  SET scopes = ARRAY(SELECT DISTINCT unnest(oidc_grants.scopes || EXCLUDED.scopes) ORDER BY 1);

-- name: AddSessionClient :exec
INSERT INTO oidc_session_clients (session_id, client_id) VALUES ($1, $2)
ON CONFLICT DO NOTHING;

-- ===== tokens =====

-- name: CreateAccessTokenRecord :exec
INSERT INTO oidc_access_tokens (id, client_id, user_id, session_id, family_id, scopes, audience, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: GetActiveAccessToken :one
SELECT * FROM oidc_access_tokens WHERE id = $1 AND revoked_at IS NULL AND expires_at > now();

-- name: RevokeAccessToken :execrows
UPDATE oidc_access_tokens SET revoked_at = now() WHERE id = $1 AND client_id = $2 AND revoked_at IS NULL;

-- name: CreateRefreshToken :one
INSERT INTO oidc_refresh_tokens (token_hash, family_id, client_id, user_id, session_id, scopes, audience, amr, auth_time, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING *;

-- name: GetRefreshTokenByHash :one
SELECT * FROM oidc_refresh_tokens WHERE token_hash = $1;

-- Atomic rotation: exactly one concurrent caller wins.
-- name: RotateRefreshToken :execrows
UPDATE oidc_refresh_tokens SET rotated_at = now()
WHERE id = $1 AND rotated_at IS NULL AND revoked_at IS NULL AND expires_at > now();

-- Revokes a token family: every refresh token and every access token in it.
-- name: RevokeTokenFamily :exec
WITH rt AS (
  UPDATE oidc_refresh_tokens SET revoked_at = now()
  WHERE oidc_refresh_tokens.family_id = sqlc.arg(family_id)::uuid AND oidc_refresh_tokens.revoked_at IS NULL
)
UPDATE oidc_access_tokens SET revoked_at = now()
WHERE oidc_access_tokens.family_id = sqlc.arg(family_id)::uuid AND oidc_access_tokens.revoked_at IS NULL;

-- name: DeleteExpiredAccessTokens :execrows
DELETE FROM oidc_access_tokens WHERE expires_at < $1;

-- name: DeleteExpiredRefreshTokens :execrows
DELETE FROM oidc_refresh_tokens WHERE expires_at < $1 OR revoked_at < $1;

-- ===== logout =====

-- name: CreateLogoutRequest :exec
INSERT INTO oidc_logout_requests (id, client_id, redirect_uri, expires_at) VALUES ($1, $2, $3, $4);

-- name: GetLogoutRequest :one
SELECT * FROM oidc_logout_requests WHERE id = $1 AND expires_at > now();

-- name: DeleteLogoutRequest :exec
DELETE FROM oidc_logout_requests WHERE id = $1;

-- name: DeleteExpiredLogoutRequests :execrows
DELETE FROM oidc_logout_requests WHERE expires_at < $1;

-- name: ClaimDueBackchannelLogouts :many
UPDATE backchannel_logouts
SET attempts = attempts + 1, next_attempt_at = now() + interval '2 minutes'
WHERE id IN (
  SELECT b.id FROM backchannel_logouts b
  WHERE b.status = 'pending' AND b.next_attempt_at <= now()
  ORDER BY b.next_attempt_at
  LIMIT $1
  FOR UPDATE SKIP LOCKED
)
RETURNING *;

-- name: MarkBackchannelSent :exec
UPDATE backchannel_logouts SET status = 'sent', sent_at = now(), last_error = NULL WHERE id = $1;

-- name: MarkBackchannelRetry :exec
UPDATE backchannel_logouts SET next_attempt_at = $2, last_error = $3 WHERE id = $1;

-- name: MarkBackchannelFailed :exec
UPDATE backchannel_logouts SET status = 'failed', last_error = $2 WHERE id = $1;

-- name: DeleteOldBackchannelLogouts :execrows
DELETE FROM backchannel_logouts WHERE status IN ('sent', 'failed') AND created_at < $1;

-- ===== signing keys =====

-- name: ListSigningKeys :many
SELECT * FROM signing_keys ORDER BY created_at;

-- name: InsertSigningKey :exec
INSERT INTO signing_keys (kid, alg, private_key, public_jwk, state, activated_at)
VALUES ($1, $2, $3, $4, $5, CASE WHEN $5 = 'active' THEN now() END);

-- name: RetireActiveKey :exec
UPDATE signing_keys SET state = 'retired', retired_at = now() WHERE state = 'active';

-- name: PromoteNextKey :execrows
UPDATE signing_keys SET state = 'active', activated_at = now() WHERE state = 'next';

-- name: DeleteRetiredKeys :execrows
DELETE FROM signing_keys WHERE state = 'retired' AND retired_at < $1;

-- name: LockSigningKeys :exec
SELECT pg_advisory_xact_lock(7262521906541817005);
