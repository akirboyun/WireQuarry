#!/usr/bin/env bash
set -euo pipefail

if [[ -n ${WIREQUARRY_POSTGRES_PASSWORD_FILE:-} ]]; then
    WIREQUARRY_POSTGRES_PASSWORD=$(<"$WIREQUARRY_POSTGRES_PASSWORD_FILE")
fi
: "${WIREQUARRY_POSTGRES_PASSWORD:?Set the WireQuarry PostgreSQL role password}"
export WIREQUARRY_POSTGRES_PASSWORD
psql --set=ON_ERROR_STOP=1 --username="$POSTGRES_USER" --dbname=postgres <<'SQL'
\getenv wirequarry_password WIREQUARRY_POSTGRES_PASSWORD
CREATE ROLE wirequarry LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'wirequarry_password';
CREATE DATABASE wirequarry OWNER wirequarry;
SQL
