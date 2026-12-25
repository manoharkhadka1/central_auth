-- name: ListSettings :many
SELECT key, value, description, updated_at, updated_by
FROM system_settings
ORDER BY key;

-- name: GetSetting :one
SELECT key, value, description, updated_at, updated_by
FROM system_settings
WHERE key = $1;

-- name: UpsertSetting :one
INSERT INTO system_settings (key, value, updated_by)
VALUES ($1, $2, $3)
ON CONFLICT (key) DO UPDATE
  SET value = EXCLUDED.value,
      updated_by = EXCLUDED.updated_by
RETURNING key, value, description, updated_at, updated_by;
