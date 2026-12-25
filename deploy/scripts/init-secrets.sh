#!/usr/bin/env sh
# Creates the Docker secrets Central Auth needs, once. Existing files are never
# overwritten — regenerating a key would make existing data unreadable:
#
#   kek               encrypts secrets at rest (TOTP seeds, signing keys).
#                     LOSE IT AND THOSE ROWS ARE GONE FOR GOOD.
#   password_pepper   keys every password hash. LOSE IT AND EVERY USER MUST
#                     RESET THEIR PASSWORD.
#   postgres_password database password.
#
# Back the first two up somewhere other than the database backups (a password
# manager or vault): a backup that holds both the data and the keys protects
# nothing.
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
dir="$root/secrets"

mkdir -p "$dir"
# The directory is private to you on the host. The files themselves must be
# world-readable because Compose bind-mounts them into containers running as
# non-root users (distroless nonroot, postgres); the 0700 directory is what
# keeps other host users out.
chmod 700 "$dir"

gen() {
  name="$1"
  bytes="$2"
  f="$dir/$name"
  if [ -s "$f" ]; then
    echo "  keep    $name"
    return
  fi
  head -c "$bytes" /dev/urandom | base64 | tr -d '\n' >"$f"
  chmod 644 "$f"
  echo "  create  $name"
}

echo "secrets in $dir"
gen postgres_password 32
gen kek 32
gen password_pepper 32

if [ ! -f "$root/.env" ]; then
  cp "$root/.env.example" "$root/.env"
  echo "  create  deploy/.env (from .env.example)"
else
  echo "  keep    deploy/.env"
fi

echo
echo "Back up deploy/secrets/kek and deploy/secrets/password_pepper now (password manager / vault)."
