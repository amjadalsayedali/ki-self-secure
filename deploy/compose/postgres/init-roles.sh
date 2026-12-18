#!/bin/sh
# Runs once on first start of the Postgres container (docker-entrypoint-initdb.d).
# Creates the two database roles from ADR-004:
#   kss_owner - owns schema "kss", used by Flyway for DDL
#   kss_app   - used by the gateway at runtime, gets only SELECT/INSERT (granted in migrations)
set -eu

: "${KSS_DB_OWNER_PASSWORD:?KSS_DB_OWNER_PASSWORD must be set}"
: "${KSS_DB_APP_PASSWORD:?KSS_DB_APP_PASSWORD must be set}"

psql -v ON_ERROR_STOP=1 \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v owner_pw="$KSS_DB_OWNER_PASSWORD" -v app_pw="$KSS_DB_APP_PASSWORD" <<'SQL'
CREATE ROLE kss_owner LOGIN PASSWORD :'owner_pw';
CREATE ROLE kss_app   LOGIN PASSWORD :'app_pw';
REVOKE ALL ON DATABASE :"DBNAME" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"DBNAME" TO kss_owner, kss_app;
CREATE SCHEMA kss AUTHORIZATION kss_owner;
GRANT USAGE ON SCHEMA kss TO kss_app;
SQL
