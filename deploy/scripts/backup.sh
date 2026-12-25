#!/bin/sh
# Daily pg_dump with rotation. Runs inside the postgres image (compose.prod.yml).
set -eu

export PGPASSWORD="$(cat "$PGPASSWORD_FILE")"
keep="${BACKUP_KEEP_DAYS:-14}"

dump() {
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  out="/backups/centralauth-$ts.dump"
  echo "backup: dumping to $out"
  # Custom format: compressed, and restorable selectively with pg_restore.
  pg_dump --format=custom --compress=9 --no-owner --file="$out.partial"
  mv "$out.partial" "$out"
  chmod 600 "$out"
  find /backups -name 'centralauth-*.dump' -type f -mtime +"$keep" -print -delete
  echo "backup: done ($(du -h "$out" | cut -f1))"
}

while true; do
  dump || echo "backup: FAILED" >&2
  sleep 86400
done
