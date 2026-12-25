-- Foundation schema.
--
-- Conventions for every migration in this directory:
--   * Primary keys are uuid DEFAULT uuidv7() (time-ordered, index-friendly;
--     native since PostgreSQL 18 — the guard below enforces that).
--   * Timestamps are timestamptz. Mutable tables get updated_at maintained by
--     the set_updated_at() trigger, never by application code.
--   * Emails are citext. Bearer secrets are stored only as sha256 digests (bytea).
--   * An applied migration is never edited. Fix forward with a new file.

-- +goose Up

-- +goose StatementBegin
DO $$
BEGIN
  IF current_setting('server_version_num')::int < 180000 THEN
    RAISE EXCEPTION 'Central Auth requires PostgreSQL 18 or newer (found %)', current_setting('server_version');
  END IF;
END
$$;
-- +goose StatementEnd

CREATE EXTENSION IF NOT EXISTS citext;

-- +goose StatementBegin
CREATE FUNCTION set_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END
$$;
-- +goose StatementEnd

-- Typed runtime settings editable from the admin console. Values are JSON so a
-- setting can be a bool, string, number or object without a column per type;
-- the Go settings service owns the schema of each key.
CREATE TABLE system_settings (
  key         text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$' AND length(key) <= 64),
  value       jsonb NOT NULL,
  description text NOT NULL DEFAULT '',
  updated_at  timestamptz NOT NULL DEFAULT now(),
  -- Admin user who last changed it. No FK yet: the users table arrives in a
  -- later migration, which adds the constraint.
  updated_by  uuid
);

CREATE TRIGGER system_settings_updated_at
  BEFORE UPDATE ON system_settings
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

INSERT INTO system_settings (key, value, description) VALUES
  ('branding.product_name', '"Central Auth"', 'Product name shown on the portal, the console and in emails'),
  ('registration.enabled',  'true',           'Allow self-service sign-up on the portal'),
  ('i18n.default_locale',   '"ja"',           'Default UI language (ja or en)');

-- +goose Down
DROP TABLE system_settings;
DROP FUNCTION set_updated_at();
