-- Phase 1: core identity — users, passwords, server-side sessions, login flows,
-- one-time tokens, the email outbox, rate limits and the audit trail.

-- +goose Up

CREATE TABLE users (
  id                uuid PRIMARY KEY DEFAULT uuidv7(),
  email             citext NOT NULL,
  email_verified_at timestamptz,
  name              text NOT NULL DEFAULT '' CHECK (length(name) <= 100),
  locale            text NOT NULL DEFAULT 'ja' CHECK (locale IN ('ja', 'en')),
  status            text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  last_login_at     timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT users_email_shape CHECK (email ~ '^[^@\s]+@[^@\s]+$' AND length(email) <= 254)
);
-- citext makes this unique case-insensitively: Taro@Example.jp == taro@example.jp.
CREATE UNIQUE INDEX users_email_key ON users (email);
CREATE INDEX users_unverified_created ON users (created_at) WHERE email_verified_at IS NULL;
CREATE TRIGGER users_updated_at BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION set_updated_at();

ALTER TABLE system_settings
  ADD CONSTRAINT system_settings_updated_by_fkey
  FOREIGN KEY (updated_by) REFERENCES users (id) ON DELETE SET NULL;

-- One password per user. `hash` is a self-describing PHC string
-- ($argon2id$v=19$m=…,t=…,p=…,k=<pepper id>$salt$hash), or a legacy bcrypt
-- hash imported from auth_service that is upgraded on the next login.
CREATE TABLE password_credentials (
  user_id    uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
  hash       text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER password_credentials_updated_at BEFORE UPDATE ON password_credentials FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Server-side sessions. The browser holds a random 256-bit token; only its
-- SHA-256 digest is stored, so a database dump yields no usable session.
CREATE TABLE sessions (
  id                  uuid PRIMARY KEY DEFAULT uuidv7(),
  token_hash          bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  user_id             uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  kind                text NOT NULL CHECK (kind IN ('user', 'admin')),
  amr                 text[] NOT NULL DEFAULT '{}',
  auth_time           timestamptz NOT NULL,
  ip                  inet,
  user_agent          text NOT NULL DEFAULT '',
  created_at          timestamptz NOT NULL DEFAULT now(),
  last_seen_at        timestamptz NOT NULL DEFAULT now(),
  idle_expires_at     timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  revoked_at          timestamptz,
  revoke_reason       text,
  CHECK (idle_expires_at <= absolute_expires_at)
);
CREATE INDEX sessions_user_active ON sessions (user_id) WHERE revoked_at IS NULL;
CREATE INDEX sessions_absolute_expiry ON sessions (absolute_expires_at);

-- A sign-in in progress. Bound to the browser by a cookie holding a random
-- token (digest stored here), so a flow cannot be continued from elsewhere.
-- New steps (mfa, consent) are added by later migrations widening the CHECK.
CREATE TABLE login_flows (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  token_hash      bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  step            text NOT NULL CHECK (step IN ('identify', 'password', 'done')),
  email           citext,
  user_id         uuid REFERENCES users (id) ON DELETE CASCADE,
  return_to       text NOT NULL DEFAULT '/account',
  failed_attempts integer NOT NULL DEFAULT 0,
  ip              inet,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  completed_at    timestamptz
);
CREATE INDEX login_flows_expiry ON login_flows (expires_at);
CREATE TRIGGER login_flows_updated_at BEFORE UPDATE ON login_flows FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Single-use emailed links. `email` pins the token to the address it was sent
-- to: if the account's email changes, outstanding links stop working.
CREATE TABLE one_time_tokens (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  purpose     text NOT NULL CHECK (purpose IN ('email_verification', 'password_reset')),
  token_hash  bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  user_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  email       citext NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  consumed_at timestamptz
);
CREATE INDEX one_time_tokens_user_open ON one_time_tokens (user_id, purpose) WHERE consumed_at IS NULL;
CREATE INDEX one_time_tokens_expiry ON one_time_tokens (expires_at);

-- Transactional outbox for email. Rows are written in the same transaction as
-- the change that caused them and delivered by the worker. The template data
-- (which can contain a reset link) is envelope-encrypted and wiped once the
-- message is sent or abandoned.
CREATE TABLE email_outbox (
  id              uuid PRIMARY KEY,
  template        text NOT NULL,
  to_address      citext NOT NULL,
  locale          text NOT NULL CHECK (locale IN ('ja', 'en')),
  payload         bytea,
  status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
  attempts        integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  last_error      text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  sent_at         timestamptz
);
CREATE INDEX email_outbox_due ON email_outbox (next_attempt_at) WHERE status = 'pending';

-- Fixed-window counters shared by every replica. UNLOGGED: no WAL, and a crash
-- that empties it merely resets the windows. Keys are hashed, never raw
-- emails or IPs.
CREATE UNLOGGED TABLE rate_limits (
  key        text PRIMARY KEY,
  count      integer NOT NULL,
  expires_at timestamptz NOT NULL
);

-- Security audit trail. No foreign keys: the record must outlive the users it
-- mentions. Rows are never updated except to null the IP after the retention
-- window (privacy); the hash chain arrives in Phase 8.
CREATE TABLE audit_events (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at     timestamptz NOT NULL DEFAULT now(),
  action          text NOT NULL,
  result          text NOT NULL CHECK (result IN ('success', 'failure')),
  actor_user_id   uuid,
  subject_user_id uuid,
  ip              inet,
  user_agent      text NOT NULL DEFAULT '',
  request_id      text NOT NULL DEFAULT '',
  details         jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_events_occurred ON audit_events (occurred_at DESC);
CREATE INDEX audit_events_subject ON audit_events (subject_user_id, occurred_at DESC) WHERE subject_user_id IS NOT NULL;

-- +goose Down
DROP TABLE audit_events;
DROP TABLE rate_limits;
DROP TABLE email_outbox;
DROP TABLE one_time_tokens;
DROP TABLE login_flows;
DROP TABLE sessions;
DROP TABLE password_credentials;
ALTER TABLE system_settings DROP CONSTRAINT system_settings_updated_by_fkey;
DROP TABLE users;
