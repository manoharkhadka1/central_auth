-- Phase 4: sign-in with Google, Microsoft and LINE; LINE LIFF token exchange.

-- +goose Up

-- Accounts may have no email address: LINE rarely shares one, and an
-- unverified provider address is never stored on the account (it could be
-- someone else's). NULL never matches an email lookup or the unique index.
ALTER TABLE users ALTER COLUMN email DROP NOT NULL;

-- External identities linked to an account. One per provider per account;
-- one account per external identity.
CREATE TABLE user_identities (
  id             uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id        uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  provider       text NOT NULL CHECK (provider IN ('google', 'microsoft', 'line')),
  -- Google: sub. Microsoft: oid (object id, stable across applications).
  -- LINE: sub (the LINE user id apps receive as line_user_id).
  subject        text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
  -- What the provider said at the last sign-in, for display only. Never used
  -- to find or link accounts unless email_verified.
  email          text,
  email_verified boolean NOT NULL DEFAULT false,
  name           text NOT NULL DEFAULT '',
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_used_at   timestamptz,
  UNIQUE (provider, subject),
  UNIQUE (user_id, provider)
);

-- One upstream authorization in progress. Bound to this browser's sign-in
-- flow (login) or to the signed-in session (connect from the account page),
-- and single use.
CREATE TABLE social_states (
  id            uuid PRIMARY KEY DEFAULT uuidv7(),
  state_hash    bytea NOT NULL UNIQUE CHECK (length(state_hash) = 32),
  provider      text NOT NULL,
  purpose       text NOT NULL CHECK (purpose IN ('login', 'link')),
  flow_id       uuid REFERENCES login_flows (id) ON DELETE CASCADE,
  session_id    uuid REFERENCES sessions (id) ON DELETE CASCADE,
  nonce         text NOT NULL,
  code_verifier text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  CHECK ((purpose = 'login') = (flow_id IS NOT NULL)),
  CHECK ((purpose = 'link') = (session_id IS NOT NULL))
);
CREATE INDEX social_states_expiry ON social_states (expires_at);

-- A provider identity waiting to be linked once the user proves which account
-- is theirs (signs in to it) or chooses to create one.
ALTER TABLE login_flows DROP CONSTRAINT login_flows_step_check;
ALTER TABLE login_flows ADD CONSTRAINT login_flows_step_check
  CHECK (step IN ('identify', 'password', 'email_code', 'mfa', 'social', 'done'));
ALTER TABLE login_flows
  ADD COLUMN link_provider       text,
  ADD COLUMN link_subject        text,
  ADD COLUMN link_email          text,
  ADD COLUMN link_email_verified boolean NOT NULL DEFAULT false,
  ADD COLUMN link_name           text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE login_flows
  DROP COLUMN link_name, DROP COLUMN link_email_verified, DROP COLUMN link_email,
  DROP COLUMN link_subject, DROP COLUMN link_provider;
DELETE FROM login_flows WHERE step = 'social';
ALTER TABLE login_flows DROP CONSTRAINT login_flows_step_check;
ALTER TABLE login_flows ADD CONSTRAINT login_flows_step_check
  CHECK (step IN ('identify', 'password', 'email_code', 'mfa', 'done'));
DROP TABLE social_states;
DROP TABLE user_identities;
DELETE FROM users WHERE email IS NULL;
ALTER TABLE users ALTER COLUMN email SET NOT NULL;
