-- ===== WebAuthn =====

-- name: SetWebAuthnHandle :one
UPDATE users SET webauthn_handle = COALESCE(webauthn_handle, $2) WHERE id = $1
RETURNING webauthn_handle;

-- name: GetUserByWebAuthnHandle :one
SELECT * FROM users WHERE webauthn_handle = $1;

-- name: ListWebAuthnCredentials :many
SELECT * FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at;

-- name: GetWebAuthnCredentialByCredentialID :one
SELECT * FROM webauthn_credentials WHERE credential_id = $1;

-- name: CreateWebAuthnCredential :one
INSERT INTO webauthn_credentials (user_id, credential_id, credential, name)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: UpdateWebAuthnCredentialUse :exec
UPDATE webauthn_credentials SET credential = $2, last_used_at = now() WHERE id = $1;

-- name: RenameWebAuthnCredential :execrows
UPDATE webauthn_credentials SET name = $3 WHERE id = $1 AND user_id = $2;

-- name: DeleteWebAuthnCredential :one
DELETE FROM webauthn_credentials WHERE id = $1 AND user_id = $2 RETURNING name;

-- name: CreateWebAuthnCeremony :one
INSERT INTO webauthn_ceremonies (session_id, purpose, data, expires_at)
VALUES ($1, $2, $3, $4)
RETURNING id;

-- Single use: the ceremony is deleted as it is read.
-- name: TakeWebAuthnCeremony :one
DELETE FROM webauthn_ceremonies
WHERE id = (
  SELECT c.id FROM webauthn_ceremonies c
  WHERE c.session_id = $1 AND c.purpose = $2 AND c.expires_at > now()
  ORDER BY c.created_at DESC LIMIT 1
)
RETURNING data;

-- name: DeleteExpiredWebAuthnCeremonies :execrows
DELETE FROM webauthn_ceremonies WHERE expires_at < $1;

-- ===== TOTP =====

-- name: UpsertPendingTOTP :exec
INSERT INTO totp_credentials (user_id, secret) VALUES ($1, $2)
ON CONFLICT (user_id) DO UPDATE SET secret = EXCLUDED.secret, confirmed_at = NULL, last_used_step = 0, created_at = now()
WHERE totp_credentials.confirmed_at IS NULL;

-- name: GetTOTP :one
SELECT * FROM totp_credentials WHERE user_id = $1;

-- name: ConfirmTOTP :execrows
UPDATE totp_credentials SET confirmed_at = now(), last_used_step = $2
WHERE user_id = $1 AND confirmed_at IS NULL;

-- Advances the replay guard; fails (0 rows) if the step was already used.
-- name: UseTOTPStep :execrows
UPDATE totp_credentials SET last_used_step = $2
WHERE user_id = $1 AND confirmed_at IS NOT NULL AND last_used_step < $2;

-- name: DeleteTOTP :execrows
DELETE FROM totp_credentials WHERE user_id = $1;

-- ===== recovery codes =====

-- name: DeleteRecoveryCodes :exec
DELETE FROM recovery_codes WHERE user_id = $1;

-- name: InsertRecoveryCode :exec
INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2);

-- name: UseRecoveryCode :execrows
UPDATE recovery_codes SET used_at = now()
WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL;

-- name: CountUnusedRecoveryCodes :one
SELECT count(*) FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL;

-- ===== email MFA =====

-- name: SetEmailMFA :exec
UPDATE users SET email_mfa = $2 WHERE id = $1;

-- ===== devices =====

-- name: CountUserDevices :one
SELECT count(*) FROM user_devices WHERE user_id = $1;

-- Returns whether the row was created (true) or already existed.
-- name: TouchUserDevice :one
INSERT INTO user_devices (user_id, device_hash, user_agent, ip)
VALUES ($1, $2, $3, $4)
ON CONFLICT (user_id, device_hash) DO UPDATE
  SET last_seen_at = now(), user_agent = EXCLUDED.user_agent, ip = EXCLUDED.ip
RETURNING (xmax = 0) AS created, trusted_until;

-- name: TrustUserDevice :exec
UPDATE user_devices SET trusted_until = $3 WHERE user_id = $1 AND device_hash = $2;

-- name: GetUserDevice :one
SELECT * FROM user_devices WHERE user_id = $1 AND device_hash = $2;

-- name: ForgetTrustedDevices :execrows
UPDATE user_devices SET trusted_until = NULL WHERE user_id = $1 AND trusted_until IS NOT NULL;

-- name: CountTrustedDevices :one
SELECT count(*) FROM user_devices WHERE user_id = $1 AND trusted_until > now();

-- ===== sessions =====

-- name: MarkSessionReauthenticated :exec
UPDATE sessions SET reauth_at = now() WHERE id = $1 AND revoked_at IS NULL;

-- ===== clients =====

-- name: SetClientRequireMFA :exec
UPDATE oauth_clients SET require_mfa = $2 WHERE id = $1;
