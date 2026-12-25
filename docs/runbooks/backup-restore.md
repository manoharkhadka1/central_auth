# Runbook: backup and restore

## What must be backed up

| Item | Where | How |
|---|---|---|
| Database | `pgdata` volume | `backup` service in `compose.prod.yml`: nightly `pg_dump -Fc` into `deploy/backups/`, kept `BACKUP_KEEP_DAYS` |
| `kek` | `deploy/secrets/kek` | **Separately** from DB backups (password manager or vault) |
| `password_pepper` | `deploy/secrets/password_pepper` | **Separately** from DB backups |
| `postgres_password` | `deploy/secrets/postgres_password` | With the other secrets |

A database dump without the KEK cannot decrypt TOTP seeds or signing keys.
Without the pepper, no password verifies. Storing dumps and keys together
would defeat both protections, so keep them apart.

Ship `deploy/backups/` off-host and encrypt it at rest (for example restic or
borg to object storage). Encrypting dumps inside the pipeline is scheduled for
Phase 8.

## Restore drill (do this quarterly)

```bash
# 1. Start an empty Postgres alongside (or on a scratch host)
docker run -d --name restore-test -e POSTGRES_PASSWORD=x postgres:18-alpine
# 2. Restore
docker cp deploy/backups/centralauth-<ts>.dump restore-test:/tmp/db.dump
docker exec restore-test createdb -U postgres centralauth
docker exec restore-test pg_restore -U postgres -d centralauth --no-owner /tmp/db.dump
# 3. Sanity check
docker exec restore-test psql -U postgres -d centralauth -c 'select version_id from goose_db_version order by id desc limit 1'
docker rm -f restore-test
```

## Real restore

1. `docker compose ... stop authd worker`
2. Restore into the `centralauth` database (as above, against the real postgres service).
3. Make sure `deploy/secrets/kek` and `password_pepper` are the ones that were in use when the dump was taken.
4. `docker compose ... up -d`. The migrate job brings the schema forward if the dump is older than the binary.
