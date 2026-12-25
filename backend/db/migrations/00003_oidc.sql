-- Phase 2: OpenID Connect provider — applications, authorization requests,
-- consent grants, tokens, signing keys, logout.

-- +goose Up

-- Registered applications (OAuth clients). Ids are chosen by operators so the
-- legacy clients (clinic, gym, fudousan) keep theirs at migration.
CREATE TABLE oauth_clients (
  id                         text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
  name                       text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  description                text NOT NULL DEFAULT '',
  logo_url                   text NOT NULL DEFAULT '',
  homepage_url               text NOT NULL DEFAULT '',
  -- web: server-side confidential app. spa/native: public client (PKCE, no secret).
  app_type                   text NOT NULL CHECK (app_type IN ('web', 'spa', 'native')),
  auth_method                text NOT NULL CHECK (auth_method IN ('client_secret_basic', 'client_secret_post', 'none')),
  redirect_uris              text[] NOT NULL DEFAULT '{}',
  post_logout_redirect_uris  text[] NOT NULL DEFAULT '{}',
  backchannel_logout_uri     text,
  grant_types                text[] NOT NULL DEFAULT '{authorization_code,refresh_token}',
  allowed_scopes             text[] NOT NULL DEFAULT '{openid,profile,email,offline_access}',
  -- First-party apps skip the consent screen; third-party apps must not.
  require_consent            boolean NOT NULL DEFAULT false,
  -- OAuth 2.1 requires PKCE for every client. Kept switchable only for
  -- certification tooling that cannot send it.
  require_pkce               boolean NOT NULL DEFAULT true,
  access_token_ttl_seconds   integer NOT NULL DEFAULT 900 CHECK (access_token_ttl_seconds BETWEEN 60 AND 86400),
  id_token_ttl_seconds       integer NOT NULL DEFAULT 3600 CHECK (id_token_ttl_seconds BETWEEN 60 AND 86400),
  refresh_token_ttl_seconds  integer NOT NULL DEFAULT 2592000 CHECK (refresh_token_ttl_seconds BETWEEN 300 AND 31536000),
  status                     text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at                 timestamptz NOT NULL DEFAULT now(),
  updated_at                 timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT oauth_clients_public_has_no_secret CHECK ((app_type = 'web') = (auth_method <> 'none'))
);
CREATE TRIGGER oauth_clients_updated_at BEFORE UPDATE ON oauth_clients FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Client secrets: high-entropy, shown once, stored as SHA-256. Several may be
-- active at once so a secret can be rotated without downtime.
CREATE TABLE oauth_client_secrets (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  client_id    text NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
  secret_hash  bytea NOT NULL UNIQUE CHECK (length(secret_hash) = 32),
  label        text NOT NULL DEFAULT '',
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz,
  last_used_at timestamptz,
  revoked_at   timestamptz
);
CREATE INDEX oauth_client_secrets_client ON oauth_client_secrets (client_id) WHERE revoked_at IS NULL;

-- Authorization requests from /oauth2/authorize until the code is redeemed.
-- id is random (not time-ordered): it appears in URLs during the flow.
CREATE TABLE oidc_auth_requests (
  id                    text PRIMARY KEY,
  client_id             text NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
  redirect_uri          text NOT NULL,
  scopes                text[] NOT NULL,
  state                 text NOT NULL DEFAULT '',
  nonce                 text NOT NULL DEFAULT '',
  response_type         text NOT NULL,
  response_mode         text NOT NULL DEFAULT '',
  code_challenge        text NOT NULL DEFAULT '',
  code_challenge_method text NOT NULL DEFAULT '',
  prompt                text[] NOT NULL DEFAULT '{}',
  max_age               integer,
  ui_locales            text[] NOT NULL DEFAULT '{}',
  login_hint            text NOT NULL DEFAULT '',
  hint_subject          text NOT NULL DEFAULT '', -- sub of a valid id_token_hint
  acr_values            text[] NOT NULL DEFAULT '{}',
  created_at            timestamptz NOT NULL DEFAULT now(),
  expires_at            timestamptz NOT NULL,
  -- Filled when the user is authenticated (and consented) for this request.
  user_id               uuid REFERENCES users (id) ON DELETE CASCADE,
  session_id            uuid REFERENCES sessions (id) ON DELETE CASCADE,
  auth_time             timestamptz,
  amr                   text[] NOT NULL DEFAULT '{}',
  consent_given         boolean NOT NULL DEFAULT false,
  denied                boolean NOT NULL DEFAULT false,
  done                  boolean NOT NULL DEFAULT false,
  code_hash             bytea UNIQUE,
  -- Set when the code is redeemed; the row is kept so a second redemption
  -- can be recognised and every token from the first one revoked.
  consumed_at           timestamptz
);
CREATE INDEX oidc_auth_requests_expiry ON oidc_auth_requests (expires_at);

-- Consent: which scopes a user has granted an application.
CREATE TABLE oidc_grants (
  user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  client_id  text NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
  scopes     text[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, client_id)
);
CREATE TRIGGER oidc_grants_updated_at BEFORE UPDATE ON oidc_grants FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Which applications a browser session has signed in to: the list of
-- back-channel logout recipients when that session ends.
CREATE TABLE oidc_session_clients (
  session_id uuid NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
  client_id  text NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (session_id, client_id)
);

-- Refresh tokens: opaque, hashed, rotated on every use. All tokens descending
-- from one code share a family; presenting a rotated-out token revokes the
-- whole family (RFC 9700 §4.14 reuse detection).
CREATE TABLE oidc_refresh_tokens (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  token_hash  bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  family_id   uuid NOT NULL,
  client_id   text NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
  user_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  session_id  uuid REFERENCES sessions (id) ON DELETE SET NULL,
  scopes      text[] NOT NULL,
  audience    text[] NOT NULL,
  amr         text[] NOT NULL DEFAULT '{}',
  auth_time   timestamptz NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  rotated_at  timestamptz,
  revoked_at  timestamptz
);
CREATE INDEX oidc_refresh_tokens_family ON oidc_refresh_tokens (family_id);
CREATE INDEX oidc_refresh_tokens_session ON oidc_refresh_tokens (session_id) WHERE revoked_at IS NULL;
CREATE INDEX oidc_refresh_tokens_expiry ON oidc_refresh_tokens (expires_at);

-- Issued JWT access tokens, by jti: lets userinfo and introspection honour
-- revocation (resource servers verifying offline rely on the short TTL).
CREATE TABLE oidc_access_tokens (
  id          uuid PRIMARY KEY,
  client_id   text NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
  user_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  session_id  uuid REFERENCES sessions (id) ON DELETE SET NULL,
  family_id   uuid,
  scopes      text[] NOT NULL,
  audience    text[] NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  revoked_at  timestamptz
);
CREATE INDEX oidc_access_tokens_session ON oidc_access_tokens (session_id) WHERE revoked_at IS NULL;
CREATE INDEX oidc_access_tokens_family ON oidc_access_tokens (family_id) WHERE family_id IS NOT NULL;
CREATE INDEX oidc_access_tokens_expiry ON oidc_access_tokens (expires_at);

-- An RP-initiated logout awaiting the user's confirmation (no valid
-- id_token_hint was presented, so a cross-site link must not sign anyone out).
CREATE TABLE oidc_logout_requests (
  id           text PRIMARY KEY,
  client_id    text REFERENCES oauth_clients (id) ON DELETE CASCADE,
  redirect_uri text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL
);

-- Token signing keys. Private keys are envelope-encrypted with the KEK.
-- Lifecycle: next (published, not yet signing) → active (signing) → retired
-- (published so outstanding tokens still verify) → deleted.
CREATE TABLE signing_keys (
  kid          text PRIMARY KEY,
  alg          text NOT NULL CHECK (alg IN ('RS256', 'ES256')),
  private_key  bytea NOT NULL,
  public_jwk   jsonb NOT NULL,
  state        text NOT NULL CHECK (state IN ('next', 'active', 'retired')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  activated_at timestamptz,
  retired_at   timestamptz
);
-- At most one active and one next key.
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (state) WHERE state IN ('active', 'next');

-- Back-channel logout notifications to deliver (worker).
CREATE TABLE backchannel_logouts (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  client_id       text NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
  user_id         uuid NOT NULL,
  session_id      uuid NOT NULL,
  status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
  attempts        integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  last_error      text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  sent_at         timestamptz
);
CREATE INDEX backchannel_logouts_due ON backchannel_logouts (next_attempt_at) WHERE status = 'pending';

-- +goose Down
DROP TABLE backchannel_logouts;
DROP TABLE signing_keys;
DROP TABLE oidc_logout_requests;
DROP TABLE oidc_access_tokens;
DROP TABLE oidc_refresh_tokens;
DROP TABLE oidc_session_clients;
DROP TABLE oidc_grants;
DROP TABLE oidc_auth_requests;
DROP TABLE oauth_client_secrets;
DROP TABLE oauth_clients;
