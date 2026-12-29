#!/bin/sh
# Runs once, when the Postgres volume is created (docker-entrypoint-initdb.d). Creates the roles the gateway's
# migrations expect (11 Data model, 0001_init.sql): kelso_owner owns the database and runs the migrations;
# kelso_app is what the gateway logs in as, neither owner nor BYPASSRLS; kelso_audit_ro reads the audit tables for
# export jobs; public_identity is this install's identity role, named after the gateway's schema (public), which owns
# the gateway's access to the identity schema "public_identity" and nothing else (29 The identity schema;
# another install on the same database has its own); the gateway's identity pool logs in as it
# (KELSO_IDENTITY_DATABASE_URL_FILE). Passwords come from the compose secrets, never from this file.
set -eu
owner=$(cat /run/secrets/pg_owner)
app=$(cat /run/secrets/pg_app)
identity=$(cat /run/secrets/pg_identity)
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -v owner_pw="$owner" -v app_pw="$app" -v identity_pw="$identity" -v db="$POSTGRES_DB" <<'SQL'
CREATE ROLE kelso_owner LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD :'owner_pw';
CREATE ROLE kelso_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD :'app_pw';
CREATE ROLE kelso_audit_ro NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
CREATE ROLE public_identity LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD :'identity_pw';
ALTER DATABASE :"db" OWNER TO kelso_owner;
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO kelso_app, kelso_audit_ro, public_identity;
SQL
