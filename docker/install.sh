#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")/.."

action=${1:-up}
case "$action" in
  up|code|stop) ;;
  *) echo 'Usage: docker/install.sh [up|code|stop]' >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || exit 2

project=${COMPOSE_PROJECT_NAME:-}
if [ -z "$project" ] && [ -f .wirequarry/project-name ]; then
  project=$(cat .wirequarry/project-name)
fi
project=${project:-wirequarry}
case "$project" in
  [!a-z0-9]*|*[!a-z0-9_-]*) echo 'Invalid COMPOSE_PROJECT_NAME.' >&2; exit 2 ;;
esac

secret_parent="$PWD/.wirequarry/install/$project"
export WIREQUARRY_INSTALL_SECRETS="$secret_parent/secrets"
export WIREQUARRY_INSTALL_POSTGRES_IMAGE="wirequarry:$project-postgres"
export WIREQUARRY_INSTALL_APP_IMAGE="wirequarry:$project-app"

prepare_secrets() {
  if [ -r "$WIREQUARRY_INSTALL_SECRETS/postgres-admin" ] && [ -r "$WIREQUARRY_INSTALL_SECRETS/postgres-app" ]; then
    return
  fi
  if [ -e "$WIREQUARRY_INSTALL_SECRETS" ] || docker volume inspect "${project}_postgres" >/dev/null 2>&1; then
    echo 'PostgreSQL already has a volume or an incomplete secret directory. Restore its original credentials or use the existing Compose configuration.' >&2
    exit 1
  fi
  if [ "$action" != up ]; then
    echo 'Run docker/install.sh up first.' >&2
    exit 1
  fi
  mkdir -p "$secret_parent"
  chmod 700 "$secret_parent"
  lock="$secret_parent/.creating-secrets"
  if ! mkdir "$lock" 2>/dev/null; then
    echo 'Another installer is preparing these secrets. Retry once it finishes.' >&2
    exit 1
  fi
  staging=
  trap '
    if [ -n "$staging" ]; then
      for file in "$staging/postgres-admin" "$staging/postgres-app"; do
        if [ -f "$file" ]; then unlink "$file"; fi
      done
      rmdir "$staging"
    fi
    rmdir "$lock"
  ' 0
  trap 'exit 1' HUP INT TERM
  if [ -d "$WIREQUARRY_INSTALL_SECRETS" ]; then
    return
  fi
  staging=$(mktemp -d "$secret_parent/.secrets.XXXXXXXX")
  openssl rand -hex 32 > "$staging/postgres-admin"
  openssl rand -hex 32 > "$staging/postgres-app"
  # Compose binds the files into containers running as different users.
  # On the host their parent directory is private.
  chmod 444 "$staging/postgres-admin" "$staging/postgres-app"
  mv "$staging" "$WIREQUARRY_INSTALL_SECRETS"
  staging=
  rmdir "$lock"
  trap - 0 HUP INT TERM
}

docker info >/dev/null
prepare_secrets
set -- -p "$project" -f compose.yaml -f docker/compose.install.yaml
if [ -n "${WIREQUARRY_INSTALL_ENV_FILE:-}" ]; then
  set -- "$@" --env-file "$WIREQUARRY_INSTALL_ENV_FILE"
fi
if [ "${WIREQUARRY_INSTALL_LAN:-0}" = 1 ]; then
  set -- "$@" -f docker/compose.lan.yaml
fi

case "$action" in
  up) docker compose "$@" up --build -d --wait ;;
  code) docker compose "$@" exec -T app python -m wirequarry.accounts --issue-setup-code ;;
  stop) docker compose "$@" stop ;;
esac
