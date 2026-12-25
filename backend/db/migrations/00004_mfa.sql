-- Phase 3: multi-factor authentication and passkeys.

-- +goose Up

-- Email codes as a second factor (the legacy service's only 2FA method;
-- weaker than TOTP/passkeys, kept so migrated users keep their protection).
ALTER TABLE users ADD COLUMN email_mfa boolean NOT NULL DEFAULT false;
-- WebAuthn user handle: 32 random bytes, created on first passkey
-- registration. Never the user id or email (the spec calls for an opaque,
-- non-identifying value; authenticators may expose it).
ALTER TABLE users ADD COLUMN webauthn_handle bytea UNIQUE CHECK (length(webauthn_handle) = 32);

-- Passkeys / security keys. `credential` is the library's credential record
-- (public key, sign count, flags, AAGUID, transports) — public data only.
CREATE TABLE webauthn_credentials (
  id            uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id       uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  credential_id bytea NOT NULL UNIQUE,
  credential    jsonb NOT NULL,
  name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_used_at  timestamptz
);
CREATE INDEX webauthn_credentials_user ON webauthn_credentials (user_id);

-- TOTP (authenticator app). The seed is envelope-encrypted (KEK), bound to the
-- user. last_used_step blocks replay of a code within its validity window.
CREATE TABLE totp_credentials (
  user_id        uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
  secret         bytea NOT NULL,
  confirmed_at   timestamptz,
  last_used_step bigint NOT NULL DEFAULT 0,
  created_at     timestamptz NOT NULL DEFAULT now()
);

-- Single-use recovery codes: HMAC-SHA256 with the pepper (≈50 bits of entropy
-- each — too little for an unkeyed hash to survive an offline attack).
CREATE TABLE recovery_codes (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  code_hash  bytea NOT NULL CHECK (length(code_hash) = 32),
  used_at    timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (user_id, code_hash)
);
CREATE INDEX recovery_codes_unused ON recovery_codes (user_id) WHERE used_at IS NULL;

-- Browsers a user has signed in from (device cookie digest). Drives
-- new-device alerts and "remember this device" (trusted_until).
CREATE TABLE user_devices (
  id            uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id       uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  device_hash   bytea NOT NULL CHECK (length(device_hash) = 32),
  user_agent    text NOT NULL DEFAULT '',
  ip            inet,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  trusted_until timestamptz,
  UNIQUE (user_id, device_hash)
);

-- WebAuthn ceremonies started by a signed-in user (add a passkey, confirm
-- identity). Sign-in ceremonies live on the login flow instead.
CREATE TABLE webauthn_ceremonies (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  session_id uuid NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
  purpose    text NOT NULL CHECK (purpose IN ('register', 'reauth')),
  data       jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL
);
CREATE INDEX webauthn_ceremonies_session ON webauthn_ceremonies (session_id, purpose);

-- Recent re-authentication for sensitive account changes, separate from
-- auth_time/amr (which describe the sign-in that applications see).
ALTER TABLE sessions ADD COLUMN reauth_at timestamptz;

-- Login flow: email-code and MFA steps, factors so far, WebAuthn challenge,
-- emailed code (HMAC digest) and step-up of an existing session.
ALTER TABLE login_flows DROP CONSTRAINT login_flows_step_check;
ALTER TABLE login_flows ADD CONSTRAINT login_flows_step_check
  CHECK (step IN ('identify', 'password', 'email_code', 'mfa', 'done'));
ALTER TABLE login_flows
  ADD COLUMN amr               text[] NOT NULL DEFAULT '{}',
  ADD COLUMN webauthn_session  jsonb,
  ADD COLUMN code_hash         bytea,
  ADD COLUMN code_expires_at   timestamptz,
  ADD COLUMN code_attempts     integer NOT NULL DEFAULT 0,
  ADD COLUMN code_sent_at      timestamptz,
  ADD COLUMN stepup_session_id uuid REFERENCES sessions (id) ON DELETE CASCADE;

-- Applications that demand a second factor (step-up at the OIDC decision point).
ALTER TABLE oauth_clients ADD COLUMN require_mfa boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE oauth_clients DROP COLUMN require_mfa;
ALTER TABLE login_flows
  DROP COLUMN stepup_session_id, DROP COLUMN code_sent_at, DROP COLUMN code_attempts,
  DROP COLUMN code_expires_at, DROP COLUMN code_hash, DROP COLUMN webauthn_session, DROP COLUMN amr;
DELETE FROM login_flows WHERE step NOT IN ('identify', 'password', 'done');
ALTER TABLE login_flows DROP CONSTRAINT login_flows_step_check;
ALTER TABLE login_flows ADD CONSTRAINT login_flows_step_check CHECK (step IN ('identify', 'password', 'done'));
ALTER TABLE sessions DROP COLUMN reauth_at;
DROP TABLE webauthn_ceremonies;
DROP TABLE user_devices;
DROP TABLE recovery_codes;
DROP TABLE totp_credentials;
DROP TABLE webauthn_credentials;
ALTER TABLE users DROP COLUMN webauthn_handle;
ALTER TABLE users DROP COLUMN email_mfa;
