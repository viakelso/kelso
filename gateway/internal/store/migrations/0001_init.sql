-- +goose Up
-- The schema of the gateway's database (docs/design/11-data-model-and-keys.md, Tables): the workspace schema, which
-- the migration runs in, and at the end the identity schema next to it.
--
-- Rules every migration follows for a table of the workspace schema:
--   * workspace_id is the first column of every primary key, unique index and foreign key, so a row can never point
--     into another workspace (the one exception is workspaces_slug, which is unique across workspaces);
--   * the table gets row-level security with FORCE and the workspace policy, by calling kelso_workspace_table(...).
-- The identity schema has its own rules, given where it starts. Rules for both:
--   * ids are opaque random strings with a type prefix (wsp_, usr_, con_, apr_, …), never labels;
--   * secrets the gateway holds are stored as <field>_enc (AEAD ciphertext), <field>_wdek (wrapped DEK) and
--     <field>_kref (key reference); opaque secrets (tokens, codes) only as SHA-256 hashes;
--   * a rule across columns that depends on what a row is for is checked by the code that writes it, not by a CHECK,
--     so that the generic seeder of the row-level security property test can fill every table.
--
-- Roles: the migrating role owns the schema (kelso_owner in production). kelso_app is used by the gateway and is
-- neither owner nor BYPASSRLS; kelso_audit_ro reads audit tables for export jobs. Creating them needs CREATEROLE;
-- the installer creates them in production, so this migration creates them only when missing.

-- +goose StatementBegin
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kelso_app') THEN
    CREATE ROLE kelso_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kelso_audit_ro') THEN
    CREATE ROLE kelso_audit_ro NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
  EXECUTE format('GRANT USAGE ON SCHEMA %I TO kelso_app, kelso_audit_ro', current_schema());
END
$$;
-- +goose StatementEnd

-- kelso_workspace_table enables and forces row-level security on a table, adds the workspace isolation policy and
-- grants kelso_app the DML it needs. Every migration that creates a table calls it.
-- +goose StatementBegin
CREATE FUNCTION kelso_workspace_table(tbl regclass) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
  EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
  EXECUTE format(
    'CREATE POLICY workspace_isolation ON %s
       USING (workspace_id = (SELECT current_setting(''kelso.workspace'', true)))
       WITH CHECK (workspace_id = (SELECT current_setting(''kelso.workspace'', true)))', tbl);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO kelso_app', tbl);
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_workspace_table(regclass) FROM PUBLIC;

-- -------------------------------------------------------------------------------------------------------------------
-- Workspaces
-- -------------------------------------------------------------------------------------------------------------------

-- The limits are settings an admin changes, not caps fixed in code: NULL keeps the gateway's default
-- (core.LimitSettings, team.Settings), a value replaces it.
--   settings                     "confirmations": {"method": "passkey" | "upstream", "floor_passkey": bool,
--                                "allow_password_only": bool, "password_only_ack": text} (ADR-0027); absent means
--                                method "passkey" and everything off. "team": {"two_person": "on" | "off"}; absent
--                                means "on" once the workspace has two admins;
--   shared_person_accounts       whether a shared connection may hold a person's token (Slack's or Mattermost's user
--                                token: the account is a person, not a bot). Off, such a connection is refused for
--                                calls and event delivery until it is made the person's own, its token is replaced by
--                                a bot's, or an admin turns this on with a step-up, for a team channel's bot account
--                                that happens to be a user;
--   invite_ttl_s                 how long a new invite stays open, in seconds;
--   users_per_workspace          active and disabled users;
--   connections_per_workspace    connections, shared and personal;
--   rules_per_workspace          rules of one policy document;
--   slug                         a DNS label, unique per instance. "default" for the workspace init creates;
--   pending_approvals_per_principal, joiners_per_approval
--                                the pending approvals one principal may hold, and the chains that may join one.
CREATE TABLE workspaces (
  workspace_id                    text        NOT NULL,
  name                            text        NOT NULL,
  plan                            text        NOT NULL DEFAULT 'self-hosted',
  settings                        jsonb       NOT NULL DEFAULT '{}'::jsonb,
  created_at                      timestamptz NOT NULL DEFAULT now(),
  shared_person_accounts          boolean     NOT NULL DEFAULT false,
  watches_per_principal           integer     CHECK (watches_per_principal > 0),
  watches_per_workspace           integer     CHECK (watches_per_workspace > 0),
  subscriptions_per_principal     integer     CHECK (subscriptions_per_principal > 0),
  subscriptions_per_workspace     integer     CHECK (subscriptions_per_workspace > 0),
  invite_ttl_s                    integer     CHECK (invite_ttl_s >= 60),
  users_per_workspace             integer     CHECK (users_per_workspace > 0),
  connections_per_workspace       integer     CHECK (connections_per_workspace > 0),
  broker_groups_per_workspace     integer     CHECK (broker_groups_per_workspace > 0),
  rules_per_workspace             integer     CHECK (rules_per_workspace > 0),
  slug                            text        NOT NULL CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
  pending_approvals_per_principal integer     CHECK (pending_approvals_per_principal > 0),
  joiners_per_approval            integer     CHECK (joiners_per_approval > 0),
  PRIMARY KEY (workspace_id),
  CHECK (workspace_id LIKE 'wsp\_%')
);
SELECT kelso_workspace_table('workspaces');
-- It spans every workspace: an index is not filtered by row-level security.
CREATE UNIQUE INDEX workspaces_slug ON workspaces (slug);

-- -------------------------------------------------------------------------------------------------------------------
-- People, agents and apps
-- -------------------------------------------------------------------------------------------------------------------

-- One row per person per workspace: the membership (29 Membership). account_id names the account on the identity side
-- (acc_…); it is NULL for a managed user that has none yet. A member who leaves keeps the row with status 'left' and
-- left_at, so the audit log keeps resolving usr_…; rejoining is a new row.
CREATE TABLE users (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  id           text        NOT NULL CHECK (id LIKE 'usr\_%'),
  handle       text        NOT NULL,
  display_name text        NOT NULL DEFAULT '',
  email        text,
  status       text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'left', 'deleted')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  left_at      timestamptz,
  account_id   text        CHECK (account_id LIKE 'acc\_%'),
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, handle),
  CONSTRAINT users_left_at CHECK (left_at IS NULL OR status = 'left')
);
SELECT kelso_workspace_table('users');
-- One account has at most one active membership per workspace.
CREATE UNIQUE INDEX users_account_active ON users (workspace_id, account_id)
  WHERE status = 'active' AND account_id IS NOT NULL;

CREATE TABLE roles (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  id           text        NOT NULL CHECK (id LIKE 'rol\_%'),
  name         text        NOT NULL,
  builtin      boolean     NOT NULL DEFAULT false,
  permissions  text[]      NOT NULL DEFAULT '{}',
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, name)
);
SELECT kelso_workspace_table('roles');

CREATE TABLE role_bindings (
  workspace_id text        NOT NULL,
  id           text        NOT NULL CHECK (id LIKE 'rbd\_%'),
  user_id      text        NOT NULL,
  role_id      text        NOT NULL,
  scope        text        NOT NULL DEFAULT 'workspace' CHECK (scope = 'workspace' OR scope LIKE 'connection:con\_%'),
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, user_id, role_id, scope),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id),
  FOREIGN KEY (workspace_id, role_id) REFERENCES roles (workspace_id, id)
);
SELECT kelso_workspace_table('role_bindings');

-- A workspace's upstream OpenID providers (29 Workspace identity providers, ADR-0026). The routes allow one per
-- workspace.
--   client_auth     client_secret_basic or private_key_jwt (the key through KeyWrapper, purpose upstream-client);
--   secret_*        the client secret, sealed under the workspace data key (write-only through the API). A
--                   client_secret_basic provider may have none yet: a change held for a second owner or admin
--                   (kelso.settings.idp@1) carries no secret, which is then set by a step-up change of its own. Until
--                   then sign-in through the provider answers provider_secret_missing;
--   allowed_hosts   the HTTPS hosts pinned from the validated discovery document;
--   settings        acr_values (requested), acr_any and amr_any (accepted), skew_s (at most 120),
--                   allow_private_network, signin_prompt_login, recheck_interval_s, offline_access;
--   events_secret_* the shared secret of the provider's signed deprovisioning events (HMAC-SHA256; ADR-0027 §8),
--                   sealed under the workspace data key; write-only through the API.
CREATE TABLE identity_providers (
  workspace_id       text        NOT NULL REFERENCES workspaces (workspace_id),
  id                 text        NOT NULL CHECK (id LIKE 'idp\_%'),
  display_name       text        NOT NULL,
  issuer             text        NOT NULL CHECK (issuer LIKE 'https://%'),
  client_id          text        NOT NULL,
  client_auth        text        NOT NULL CHECK (client_auth IN ('client_secret_basic', 'private_key_jwt')),
  secret_enc         bytea,
  secret_wdek        bytea,
  secret_kref        text,
  allowed_hosts      text[]      NOT NULL DEFAULT '{}',
  settings           jsonb       NOT NULL DEFAULT '{}'::jsonb,
  created_by         text        NOT NULL,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  events_secret_enc  bytea,
  events_secret_wdek bytea,
  events_secret_kref text,
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, issuer),
  FOREIGN KEY (workspace_id, created_by) REFERENCES users (workspace_id, id),
  CHECK ((secret_enc IS NULL) = (secret_wdek IS NULL) AND (secret_enc IS NULL) = (secret_kref IS NULL)),
  CONSTRAINT identity_providers_events_secret CHECK ((events_secret_enc IS NULL) = (events_secret_wdek IS NULL)
    AND (events_secret_enc IS NULL) = (events_secret_kref IS NULL))
);
SELECT kelso_workspace_table('identity_providers');

-- A person's sign-ins at the workspace's providers. (issuer, subject) resolves only among the links of the
-- workspace's own providers (29 Two reaches of sign-in).
--   last_auth_at       the auth_time of the last accepted upstream token of the link, on the provider's clock; a
--                      confirmation needs a strictly later one (ADR-0027 §2.4);
--   signin_required_at when the recheck's refresh last got a definitive answer for the link (invalid_grant, or another
--                      subject; ADR-0026 §6). The link then needs a fresh upstream sign-in: the upstream web sessions
--                      that began before it end at their next request, and the recheck refuses until one;
--   signed_in_at       when the gateway last accepted a sign-in or a link, on the gateway's clock. The recheck compares
--                      signin_required_at with this and not with last_auth_at, which a confirmation also moves (it is
--                      not a sign-in) and which the skew allowed against the provider's clock makes too lenient.
CREATE TABLE oidc_links (
  workspace_id           text        NOT NULL,
  id                     text        NOT NULL CHECK (id LIKE 'oid\_%'),
  user_id                text        NOT NULL,
  issuer                 text        NOT NULL,
  subject                text        NOT NULL,
  last_checked_at        timestamptz,
  idp_refresh_token_enc  bytea,
  idp_refresh_token_wdek bytea,
  idp_refresh_token_kref text,
  created_at             timestamptz NOT NULL DEFAULT now(),
  last_auth_at           timestamptz,
  signin_required_at     timestamptz,
  signed_in_at           timestamptz,
  idp_id                 text        NOT NULL,
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, issuer, subject),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id),
  FOREIGN KEY (workspace_id, idp_id) REFERENCES identity_providers (workspace_id, id)
);
SELECT kelso_workspace_table('oidc_links');

-- A device or agent is "seen" when it signs in or refreshes a token family: access tokens live minutes, so that is
-- accurate to about their lifetime without a write per request. last_seen_address is the client address the gateway
-- saw (behind a trusted proxy, the forwarded one).
CREATE TABLE devices (
  workspace_id      text        NOT NULL,
  id                text        NOT NULL CHECK (id LIKE 'dev\_%'),
  user_id           text        NOT NULL,
  name              text        NOT NULL DEFAULT '',
  dpop_jkt          text,
  status            text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  created_at        timestamptz NOT NULL DEFAULT now(),
  last_seen_at      timestamptz,
  last_seen_address text        NOT NULL DEFAULT '',
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id)
);
SELECT kelso_workspace_table('devices');

CREATE TABLE agents (
  workspace_id      text        NOT NULL,
  id                text        NOT NULL CHECK (id LIKE 'agt\_%'),
  parent_id         text        NOT NULL,  -- usr_, dev_ or app_ principal that registered it
  owner_user_id     text        NOT NULL,  -- the root user of the parent
  name              text        NOT NULL,
  jkt               text        NOT NULL,  -- registered DPoP key thumbprint
  status            text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  created_at        timestamptz NOT NULL DEFAULT now(),
  last_seen_at      timestamptz,
  last_seen_address text        NOT NULL DEFAULT '',
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, owner_user_id) REFERENCES users (workspace_id, id)
);
SELECT kelso_workspace_table('agents');
-- A name is unique among its parent's active agents only, so registering an agent again under the name of a revoked one
-- works. The revoked row keeps its name for the audit trail and the names a notification shows.
CREATE UNIQUE INDEX agents_active_name ON agents (workspace_id, parent_id, name) WHERE status = 'active';

-- Apps and services are principals; oauth_clients holds what an app registered.
CREATE TABLE apps (
  workspace_id       text        NOT NULL REFERENCES workspaces (workspace_id),
  id                 text        NOT NULL CHECK (id LIKE 'app\_%'),
  name               text        NOT NULL,
  client_id          text        NOT NULL,
  redirect_uris      text[]      NOT NULL DEFAULT '{}',
  client_auth_method text        NOT NULL CHECK (client_auth_method IN ('private_key_jwt', 'none')),
  jwks_url           text,
  cimd_url           text,
  status             text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, client_id)
);
SELECT kelso_workspace_table('apps');

CREATE TABLE services (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  id           text        NOT NULL CHECK (id LIKE 'svc\_%'),
  name         text        NOT NULL,
  client_id    text        NOT NULL,
  jwks         jsonb       NOT NULL,
  status       text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, client_id)
);
SELECT kelso_workspace_table('services');

-- Enrol codes printed by `kelso-gateway admin enrol-code` (single-use, 10 min). Their locator is on the identity side.
CREATE TABLE enrol_codes (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  id           text        NOT NULL CHECK (id LIKE 'enr\_%'),
  secret_hash  bytea       NOT NULL,
  user_id      text,
  expires_at   timestamptz NOT NULL,
  used_at      timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, secret_hash)
);
SELECT kelso_workspace_table('enrol_codes');

-- Invitations (29 Invitations): kelso_inv_<id>_<secret>, stored as the SHA-256 of the secret only. Single-use, with a
-- role of at most admin (owner is granted after joining). The token's public id also has a credential locator on the
-- identity side, written with it.
CREATE TABLE invites (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  id           text        NOT NULL CHECK (id LIKE 'inv\_%'),
  secret_hash  bytea       NOT NULL,
  role_id      text        NOT NULL,
  created_by   text        NOT NULL,
  expires_at   timestamptz NOT NULL,
  accepted_at  timestamptz,
  accepted_by  text,  -- the usr_ the accept created
  revoked_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, secret_hash),
  FOREIGN KEY (workspace_id, role_id) REFERENCES roles (workspace_id, id),
  FOREIGN KEY (workspace_id, created_by) REFERENCES users (workspace_id, id),
  FOREIGN KEY (workspace_id, accepted_by) REFERENCES users (workspace_id, id),
  CHECK ((accepted_at IS NULL) = (accepted_by IS NULL))
);
SELECT kelso_workspace_table('invites');

-- Granting owner takes two people: an owner offers the role with a step-up, and the grantee takes it with a step-up of
-- their own before the offer expires (14 Roles). One offer per user; a new one replaces the old one, and taking the
-- role (or a change that ends the grantee's membership) deletes it.
CREATE TABLE owner_offers (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  user_id      text        NOT NULL,
  offered_by   text        NOT NULL,
  expires_at   timestamptz NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, user_id),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id),
  -- user_id differs from offered_by: the service reads a request for oneself as taking an offer, never as making one.
  FOREIGN KEY (workspace_id, offered_by) REFERENCES users (workspace_id, id)
);
SELECT kelso_workspace_table('owner_offers');

-- A user's first passkey where the workspace requires a floor passkey (kelso.passkey.enrol@1; ADR-0027 §7). One row
-- per user: the approval it waits for, and once a second owner or admin approved it, until when the user may register
-- (the passkey service's RegistrationGate then lets the registration start and finish). used_at is the registration
-- that used it, once: a second one needs another approval. The next hold replaces the row.
CREATE TABLE passkey_enrolments (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  user_id      text        NOT NULL,
  approval_id  text        NOT NULL,
  held_at      timestamptz NOT NULL,
  approved_at  timestamptz,
  expires_at   timestamptz,
  used_at      timestamptz,
  PRIMARY KEY (workspace_id, user_id),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id),
  CHECK ((approved_at IS NULL) = (expires_at IS NULL)),
  CHECK (used_at IS NULL OR approved_at IS NOT NULL)
);
SELECT kelso_workspace_table('passkey_enrolments');

-- An app's registration (ADR-0031). automation is NULL only for a record written without it, and reads as automated
-- (fails closed); the API never writes NULL.
--   signed_approval_decisions whether the app approves or rejects held calls of the person it acts for with a decision
--                             signed by its registered key (docs/design/35-client-approvals.md);
--   approval_max_age          how old such a decision and its step-up may be, in seconds; NULL keeps the gateway's
--                             default (core.DefaultApprovalMaxAge);
--   keys_logged               the digest of the key set the last app.keys_seen entry logged for the app (SHA-256 over
--                             each key's kid and thumbprint, in kid order). A set the app registers, changes to or
--                             serves at its JWKS URL is logged once, before any decision signed with its key is
--                             accepted, so an offline verifier ties the decision's key to the app.
CREATE TABLE oauth_clients (
  workspace_id              text        NOT NULL,
  app_id                    text        NOT NULL,
  jwks                      jsonb,                              -- public keys only
  jwks_url                  text,
  grants                    text[]      NOT NULL DEFAULT '{}',
  scopes                    text[]      NOT NULL DEFAULT '{}',  -- the most the app may ask for
  max_level                 text        NOT NULL DEFAULT 'standard' CHECK (max_level IN ('standard')),
  automation                text        CHECK (automation IN ('interactive', 'automated')),
  mint_taint_floor          text        NOT NULL DEFAULT 'none' CHECK (mint_taint_floor IN ('none', 'base', 'high')),
  changed_by                text        NOT NULL,               -- who set automation and mint_taint_floor last
  created_at                timestamptz NOT NULL DEFAULT now(),
  updated_at                timestamptz NOT NULL DEFAULT now(),
  signed_approval_decisions boolean     NOT NULL DEFAULT false,
  approval_max_age          integer     CHECK (approval_max_age > 0),
  keys_logged               text,
  PRIMARY KEY (workspace_id, app_id),
  FOREIGN KEY (workspace_id, app_id) REFERENCES apps (workspace_id, id) ON DELETE CASCADE,
  CHECK (jwks IS NOT NULL OR jwks_url IS NOT NULL)
);
SELECT kelso_workspace_table('oauth_clients');

-- private_key_jwt replay protection: an assertion's jti is accepted once until its exp.
CREATE TABLE oauth_client_jtis (
  workspace_id text        NOT NULL,
  app_id       text        NOT NULL,
  jti_hash     bytea       NOT NULL,  -- SHA-256 of the jti
  expires_at   timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, app_id, jti_hash),
  FOREIGN KEY (workspace_id, app_id) REFERENCES apps (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('oauth_client_jtis');

-- What a user lets an app use. rules are connector ids: a connection of one of them that the user adds later is written
-- to connections as it is added, so connections stays the one list of what the app may use (27 Connection grant rules
-- for apps).
CREATE TABLE app_consents (
  workspace_id text        NOT NULL,
  user_id      text        NOT NULL,
  app_id       text        NOT NULL,
  scopes       text[]      NOT NULL DEFAULT '{}',
  connections  text[]      NOT NULL DEFAULT '{}',  -- connection ids the user left ticked
  consented_at timestamptz NOT NULL DEFAULT now(),
  rules        text[]      NOT NULL DEFAULT '{}',
  PRIMARY KEY (workspace_id, user_id, app_id),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id),
  FOREIGN KEY (workspace_id, app_id) REFERENCES apps (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('app_consents');
-- A disabled app's consents are found by app.
CREATE INDEX app_consents_app ON app_consents (workspace_id, app_id);

-- -------------------------------------------------------------------------------------------------------------------
-- Tokens
-- -------------------------------------------------------------------------------------------------------------------

-- Exactly one of the two creators is recorded: the token family that created the session, or, for one created with a
-- user's web session, the user, whose lineage is the whole tree under them (05 Work sessions).
CREATE TABLE work_sessions (
  workspace_id         text        NOT NULL REFERENCES workspaces (workspace_id),
  id                   text        NOT NULL CHECK (id LIKE 'ws\_%'),
  root_principal_id    text        NOT NULL,
  creator_family_id    text,  -- the family that created it; joining checks lineage against it
  parent_session_id    text,  -- inherited from (taint starts at the parent's)
  taint                text        NOT NULL DEFAULT 'none' CHECK (taint IN ('none', 'base', 'high')),
  conf_max             text        NOT NULL DEFAULT 'public'
                                   CHECK (conf_max IN ('public', 'org', 'private', 'restricted')),
  created_at           timestamptz NOT NULL DEFAULT now(),
  last_active_at       timestamptz NOT NULL DEFAULT now(),
  expires_at           timestamptz NOT NULL,
  closed_at            timestamptz,
  creator_principal_id text,
  PRIMARY KEY (workspace_id, id),
  CONSTRAINT work_sessions_creator CHECK (creator_family_id IS NOT NULL OR creator_principal_id LIKE 'usr\_%')
);
SELECT kelso_workspace_table('work_sessions');
CREATE INDEX work_sessions_creator_family ON work_sessions (workspace_id, creator_family_id);

--   root_principal_id  the chain root (usr_…): listing a user's families and root binding without walking the tree;
--   not_after          the absolute ceiling of the family: the constraint TTL, every ancestor's ceiling, the top
--                      level's lifetime. expires_at slides on refresh but never past not_after;
--   auth_time          time of the passkey assertion that minted a top family (policy and audit see it);
--   refreshable        false for top families (05 Access levels);
--   resource           the audience its access tokens carry (RFC 8707), kept across refreshes;
--   app_id             the app the family was issued to: tokens carry the user as subject and act with the app
--                      (ADR-0031). Set on the family a registered app's code redemption creates; families exchanged
--                      from it inherit the app through the chain (principal.app is the nearest family's app_id).
CREATE TABLE token_families (
  workspace_id        text        NOT NULL REFERENCES workspaces (workspace_id),
  id                  text        NOT NULL CHECK (id LIKE 'fam\_%'),
  principal_id        text        NOT NULL,
  parent_family_id    text,
  level               text        NOT NULL CHECK (level IN ('standard', 'reviewer', 'top')),
  scopes              text[]      NOT NULL DEFAULT '{}',
  constraints         jsonb       NOT NULL DEFAULT '{}'::jsonb,
  constraints_version integer     NOT NULL DEFAULT 1,
  wsid                text,
  dpop_jkt            text,
  client_id           text,
  depth               integer     NOT NULL DEFAULT 0 CHECK (depth BETWEEN 0 AND 8),
  created_at          timestamptz NOT NULL DEFAULT now(),
  expires_at          timestamptz NOT NULL,
  revoked_at          timestamptz,
  revoked_reason      text,
  root_principal_id   text,
  not_after           timestamptz,
  auth_time           timestamptz,
  refreshable         boolean     NOT NULL DEFAULT true,
  resource            text,
  app_id              text,
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, parent_family_id) REFERENCES token_families (workspace_id, id),
  FOREIGN KEY (workspace_id, wsid) REFERENCES work_sessions (workspace_id, id)
);
SELECT kelso_workspace_table('token_families');
CREATE INDEX token_families_parent ON token_families (workspace_id, parent_family_id);
CREATE INDEX token_families_principal ON token_families (workspace_id, principal_id);
CREATE INDEX token_families_root ON token_families (workspace_id, root_principal_id);
-- Revoking a user's consent or disabling an app ends every token family issued to it.
CREATE INDEX token_families_app ON token_families (workspace_id, app_id, root_principal_id) WHERE app_id IS NOT NULL;

CREATE TABLE refresh_tokens (
  workspace_id text        NOT NULL,
  id           text        NOT NULL CHECK (id LIKE 'rt\_%'),
  family_id    text        NOT NULL,
  secret_hash  bytea       NOT NULL,
  rotated_from text,
  used_at      timestamptz,
  expires_at   timestamptz NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, family_id) REFERENCES token_families (workspace_id, id)
);
SELECT kelso_workspace_table('refresh_tokens');
-- Revoking a family touches all of its tokens.
CREATE INDEX refresh_tokens_family ON refresh_tokens (workspace_id, family_id);

CREATE TABLE pats (
  workspace_id text        NOT NULL,
  id           text        NOT NULL CHECK (id LIKE 'pat\_%'),
  principal_id text        NOT NULL,
  name         text        NOT NULL DEFAULT '',
  secret_hash  bytea       NOT NULL,
  scopes       text[]      NOT NULL DEFAULT '{}',
  constraints  jsonb       NOT NULL DEFAULT '{}'::jsonb,
  ip_allow     text[]      NOT NULL DEFAULT '{}',
  expires_at   timestamptz NOT NULL,
  revoked_at   timestamptz,
  last_used_at timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id)
);
SELECT kelso_workspace_table('pats');

-- RFC 8628 device authorization requests. client_address is where the request came from, which the confirm page shows
-- ("was this you?"); device_name is the name the approver gave the device; family_id is the family the code was
-- redeemed for (single use).
CREATE TABLE device_authorizations (
  workspace_id     text        NOT NULL REFERENCES workspaces (workspace_id),
  id               text        NOT NULL CHECK (id LIKE 'dva\_%'),
  device_code_hash bytea       NOT NULL,
  user_code        text        NOT NULL,  -- short, shown on the device, compared case-insensitively
  client_id        text        NOT NULL,
  scopes           text[]      NOT NULL DEFAULT '{}',
  dpop_jkt         text,
  status           text        NOT NULL DEFAULT 'pending'
                               CHECK (status IN ('pending', 'approved', 'denied', 'consumed', 'expired')),
  user_id          text,
  device_id        text,
  poll_interval    integer     NOT NULL DEFAULT 5,
  last_polled_at   timestamptz,
  expires_at       timestamptz NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  device_name      text        NOT NULL DEFAULT '',
  family_id        text,
  client_address   text        NOT NULL DEFAULT '',
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, device_code_hash),
  UNIQUE (workspace_id, user_code)
);
SELECT kelso_workspace_table('device_authorizations');

-- Authorization codes (authorization code + PKCE; the top level). family_id is the family issued for the code: a reused
-- code revokes it (RFC 6749 §4.1.2, OAuth 2.1). session_ttl_s is the admin session length the user chose on the consent
-- page (05 Access levels: `kelso login --admin --ttl`): the top family ends this long after the code is redeemed,
-- within the operator's cap; NULL keeps the top access token's lifetime.
CREATE TABLE authorization_codes (
  workspace_id   text        NOT NULL REFERENCES workspaces (workspace_id),
  id             text        NOT NULL CHECK (id LIKE 'acd\_%'),
  code_hash      bytea       NOT NULL,
  client_id      text        NOT NULL,
  redirect_uri   text        NOT NULL,
  code_challenge text        NOT NULL,  -- S256
  user_id        text        NOT NULL,
  scopes         text[]      NOT NULL DEFAULT '{}',
  level          text        NOT NULL CHECK (level IN ('standard', 'reviewer', 'top')),
  resource       text        NOT NULL,
  dpop_jkt       text,
  passkey_at     timestamptz,           -- time of the fresh passkey assertion (top)
  expires_at     timestamptz NOT NULL,
  used_at        timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now(),
  family_id      text,
  session_ttl_s  integer     CHECK (session_ttl_s > 0),
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, code_hash)
);
SELECT kelso_workspace_table('authorization_codes');

-- The reader session of a token family (23 Taint: who read what). An interactive app's family gets one reader session,
-- shared by its subscriptions, that the family's own reads and event deliveries raise and that no token writes under.
-- The session itself is a work session (its taint is persisted and monotonic there); this table only remembers which
-- one belongs to the family.
CREATE TABLE taint_reader_sessions (
  workspace_id text        NOT NULL,
  family_id    text        NOT NULL,
  session_id   text        NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, family_id),
  UNIQUE (workspace_id, session_id),
  FOREIGN KEY (workspace_id, family_id) REFERENCES token_families (workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, session_id) REFERENCES work_sessions (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('taint_reader_sessions');

-- -------------------------------------------------------------------------------------------------------------------
-- Confirmations and the upstream relying party
-- -------------------------------------------------------------------------------------------------------------------

-- Every step-up, approval and connection confirmation challenge, passkey or upstream (ADR-0027 §2, the Confirmer port).
-- Sign-in and registration challenges are the identity side's webauthn_ceremonies.
--   purpose        what is confirmed: step_up (a request, by its hash), approval (a statement), connection (a
--                  connection confirmation statement, 28), link (linking an upstream identity);
--   reference      the id of what is confirmed (approval, connection, link target); empty for step_up;
--   method         the confirmation method the challenge was created in; a method switch invalidates it;
--   challenge      the WebAuthn challenge (passkey method; for an upstream challenge the derived nonce's input);
--   bound_hash     the bound value: the step-up request hash or the statement hash;
--   bound_request  the canonical request (JCS) or statement a page shows and recomputes bound_hash from;
--   summary        what the confirm dialog says, written by the gateway from bound_request and logged with the step-up;
--   handoff        an assertion a browser deposited for a CLI hand-off (StepUpAssertion as JSON), handoff_at when; only
--                  the principal that asked collects it;
--   binder_hash    SHA-256 of the browser's __Host-kelso-upstream binder cookie (upstream);
--   state_hash     SHA-256 of the OAuth state (upstream);
--   pkce_*         the PKCE verifier, sealed under the workspace data key (upstream);
--   idp_id         the provider the upstream round-trip was started for;
--   upstream_ok_at the upstream half of a floor action verified, idt_hash the ID token it consumed;
--   confirmed_at   an upstream step-up the callback confirmed, still to be spent by the repeated request;
--   denied_at      denied from the hand-off page; used_at spent (single use, used_at IS NULL);
--   upstream_iss, upstream_sub
--                  who at the provider confirmed an upstream step-up (ADR-0027 §2.6): the callback records them, and
--                  the repeated request that spends the challenge writes them on its step_up audit entry;
--   floor          the challenge needs both halves (ADR-0027 §7): the upstream confirmation and then a passkey
--                  assertion over the same bound value. Set at creation and never cleared;
--   upstream_idt   the accepted ID token of the upstream half of a floor approval, kept until the passkey half records
--                  the decision with both evidences (it goes into the approval.decided entry then);
--   upstream_key   the provider key that signed it (evidence.UpstreamKey as JSON) and upstream_client the client it was
--                  issued to, so the decision verifies the evidence as offline verification does;
--   upstream_exp   that token's exp: a passkey half after it is refused before anything else is checked.
-- An expired challenge is swept, the token with it. That only an upstream challenge has state, binder and PKCE, and
-- that a denied challenge is never spent, are the Confirmer's rules, checked in its queries.
CREATE TABLE confirm_challenges (
  workspace_id    text        NOT NULL REFERENCES workspaces (workspace_id),
  id              text        NOT NULL CHECK (id LIKE 'cch\_%'),
  purpose         text        NOT NULL CHECK (purpose IN ('step_up', 'approval', 'connection', 'link')),
  reference       text        NOT NULL DEFAULT '',
  method          text        NOT NULL CHECK (method IN ('passkey', 'upstream')),
  user_id         text,
  principal_id    text,
  session_id      text,
  challenge       bytea,
  bound_hash      bytea,
  bound_request   bytea,
  summary         text,
  handoff         bytea,
  handoff_at      timestamptz,
  binder_hash     bytea,
  state_hash      bytea,
  pkce_enc        bytea,
  pkce_wdek       bytea,
  pkce_kref       text,
  idp_id          text,
  upstream_ok_at  timestamptz,
  idt_hash        bytea,
  confirmed_at    timestamptz,
  denied_at       timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  used_at         timestamptz,
  upstream_iss    text,
  upstream_sub    text,
  floor           boolean     NOT NULL DEFAULT false,
  upstream_idt    text,
  upstream_key    jsonb,
  upstream_client text,
  upstream_exp    timestamptz,
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id),
  CHECK ((pkce_enc IS NULL) = (pkce_wdek IS NULL) AND (pkce_enc IS NULL) = (pkce_kref IS NULL)),
  FOREIGN KEY (workspace_id, idp_id) REFERENCES identity_providers (workspace_id, id),
  CONSTRAINT confirm_challenges_upstream_who CHECK ((upstream_iss IS NULL) = (upstream_sub IS NULL))
);
SELECT kelso_workspace_table('confirm_challenges');
CREATE UNIQUE INDEX confirm_challenges_state ON confirm_challenges (workspace_id, state_hash)
  WHERE state_hash IS NOT NULL;
CREATE INDEX confirm_challenges_expiry ON confirm_challenges (workspace_id, expires_at);

-- ID tokens already accepted for a confirmation: an ID token is spent once, on any challenge (ADR-0027 §2.4). Swept
-- after expires_at plus the provider's skew.
CREATE TABLE upstream_consumed_tokens (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  token_hash   bytea       NOT NULL,  -- SHA-256 of the compact ID token
  expires_at   timestamptz NOT NULL,  -- the token's exp
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, token_hash)
);
SELECT kelso_workspace_table('upstream_consumed_tokens');
CREATE INDEX upstream_consumed_tokens_expiry ON upstream_consumed_tokens (workspace_id, expires_at);

-- The provider signing keys kelso has accepted a token under, per provider. The first acceptance writes
-- upstream.key_seen to the audit log, which offline verification of upstream evidence reads. kid is in the key: a
-- provider that republishes a key under a new kid gets a new row and a new upstream.key_seen, which offline
-- verification matches by kid when the token names one.
CREATE TABLE upstream_keys (
  workspace_id  text        NOT NULL REFERENCES workspaces (workspace_id),
  idp_id        text        NOT NULL,
  thumbprint    bytea       NOT NULL,  -- RFC 7638 JWK thumbprint (SHA-256)
  kid           text        NOT NULL DEFAULT '',
  jwk           jsonb       NOT NULL,  -- the public JWK as published
  jwks_uri      text        NOT NULL,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, idp_id, thumbprint, kid),
  FOREIGN KEY (workspace_id, idp_id) REFERENCES identity_providers (workspace_id, id)
);
SELECT kelso_workspace_table('upstream_keys');

-- Authorization requests in flight, one per round trip to the provider, whatever its purpose. The callback finds one by
-- the hash of its state and spends it once (used_at IS NULL):
--   idp_id        the provider it was started for (the state names it). No foreign key: the relying party deletes a
--                 provider's rows with the provider;
--   challenge_id  the confirmation challenge a link or confirm round trip completes (cch_…, confirm_challenges);
--   user_id       the signed-in user who started a link or confirm round trip; session_id their web session;
--   enrol_code_id the enrol code a first-run or recovery link spends at the callback;
--   binder_hash   SHA-256 of the browser's __Host-kelso-upstream binder cookie (ADR-0027 §2.4);
--   nonce         the nonce sent: random for sign_in, derived from the challenge for link and confirm;
--   pkce_*        the PKCE verifier, sealed under the workspace data key;
--   dpop_jkt      the DPoP key of the page that began a sign_in, which the new web session is bound to;
--   return_to     the path on the gateway's web origin the callback redirects to.
-- Which columns a purpose fills (a sign_in has no challenge, user or enrol code; a confirm has a challenge) is the
-- relying party's rule, checked in its code.
CREATE TABLE upstream_requests (
  workspace_id  text        NOT NULL REFERENCES workspaces (workspace_id),
  state_hash    bytea       NOT NULL,
  idp_id        text        NOT NULL CHECK (idp_id LIKE 'idp\_%'),
  purpose       text        NOT NULL CHECK (purpose IN ('sign_in', 'link', 'confirm')),
  challenge_id  text        CHECK (challenge_id LIKE 'cch\_%'),
  user_id       text,
  session_id    text,
  enrol_code_id text,
  binder_hash   bytea       NOT NULL,
  nonce         text        NOT NULL,
  pkce_enc      bytea       NOT NULL,
  pkce_wdek     bytea       NOT NULL,
  pkce_kref     text        NOT NULL,
  dpop_jkt      text,
  return_to     text        NOT NULL DEFAULT '',
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  used_at       timestamptz,
  PRIMARY KEY (workspace_id, state_hash),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id)
);
SELECT kelso_workspace_table('upstream_requests');
CREATE INDEX upstream_requests_expiry ON upstream_requests (workspace_id, expires_at);

-- The ID token of the sign-in that admitted a web session through the provider, sealed under the workspace data key,
-- kept for RP-initiated logout (id_token_hint, ADR-0026 §7) until the session ends.
CREATE TABLE upstream_sessions (
  workspace_id  text        NOT NULL REFERENCES workspaces (workspace_id),
  session_id    text        NOT NULL CHECK (session_id LIKE 'wss\_%'),
  idp_id        text        NOT NULL CHECK (idp_id LIKE 'idp\_%'),
  user_id       text        NOT NULL,
  id_token_enc  bytea       NOT NULL,
  id_token_wdek bytea       NOT NULL,
  id_token_kref text        NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, session_id),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id)
);
SELECT kelso_workspace_table('upstream_sessions');
CREATE INDEX upstream_sessions_expiry ON upstream_sessions (workspace_id, expires_at);

-- The deprovisioning events a provider delivered (ADR-0027 §8), by the SHA-256 of their body, kept while a delivery of
-- the same body could still be accepted (its time within the tolerance): a replay or a retry ends nothing twice and is
-- logged once.
CREATE TABLE upstream_events (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  idp_id       text        NOT NULL,
  body_hash    bytea       NOT NULL,
  expires_at   timestamptz NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, idp_id, body_hash),
  FOREIGN KEY (workspace_id, idp_id) REFERENCES identity_providers (workspace_id, id)
);
SELECT kelso_workspace_table('upstream_events');
CREATE INDEX upstream_events_expiry ON upstream_events (workspace_id, expires_at);

-- -------------------------------------------------------------------------------------------------------------------
-- Brokers
-- -------------------------------------------------------------------------------------------------------------------

CREATE TABLE broker_groups (
  workspace_id       text        NOT NULL REFERENCES workspaces (workspace_id),
  id                 text        NOT NULL CHECK (id LIKE 'bgr\_%'),
  name               text        NOT NULL,
  labels             jsonb       NOT NULL DEFAULT '{}'::jsonb,
  auto_approve       boolean     NOT NULL DEFAULT false,
  required_assurance text        NOT NULL DEFAULT 'none'
                                 CHECK (required_assurance IN ('none', 'self-reported', 'platform-attested')),
  created_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, name)
);
SELECT kelso_workspace_table('broker_groups');

--   join_gid        the gateway identity hash (gid) the broker's join token carried (ADR-0025): clients recompute the
--                   SAS with it;
--   disconnected_at when the broker's last tunnel session ended; NULL while connected or never connected;
--   registered_from the address the broker registered from: the TCP peer the gateway's listener saw at the first
--                   registration (no forwarded headers are read). Behind a NAT, an L4 load balancer or Docker's
--                   userland proxy it is that hop's address. The admin sees it before approving a pending broker;
--   name            the broker's name for people; '' when none was given. Brokers are addressed by id.
CREATE TABLE brokers (
  workspace_id    text        NOT NULL,
  id              text        NOT NULL CHECK (id LIKE 'brk\_%'),
  group_id        text        NOT NULL,
  identity_pub    bytea       NOT NULL,
  sealing_pub     bytea       NOT NULL,
  sealing_pub_sig bytea       NOT NULL,  -- identity key's Ed25519 signature over pkg/sas.SealingKeyMessage
  status          text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'revoked')),
  assurance       text        NOT NULL DEFAULT 'none'
                              CHECK (assurance IN ('none', 'self-reported', 'platform-attested')),
  version         text        NOT NULL DEFAULT '',
  sas             text        NOT NULL,  -- display only; clients recompute it (pkg/sas)
  host_claims     jsonb       NOT NULL DEFAULT '{}'::jsonb,
  store_mode      text        NOT NULL DEFAULT 'local' CHECK (store_mode IN ('local', 'gateway-sealed')),
  state_digest    bytea,
  manifests       jsonb       NOT NULL DEFAULT '[]'::jsonb,
  join_token_id   text        NOT NULL,  -- input of the SAS; returned in SealTarget
  approved_by     text,
  approved_at     timestamptz,
  cert_not_after  timestamptz,
  last_seen       timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now(),
  join_gid        bytea,
  disconnected_at timestamptz,
  registered_from text        NOT NULL DEFAULT '',
  name            text        NOT NULL DEFAULT '' CHECK (name = '' OR name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, group_id) REFERENCES broker_groups (workspace_id, id)
);
SELECT kelso_workspace_table('brokers');
CREATE INDEX brokers_group ON brokers (workspace_id, group_id, status);
CREATE UNIQUE INDEX brokers_join_token ON brokers (workspace_id, join_token_id);
CREATE UNIQUE INDEX brokers_workspace_name ON brokers (workspace_id, name) WHERE name <> '';

CREATE TABLE broker_join_tokens (
  workspace_id      text        NOT NULL,
  id                text        NOT NULL CHECK (id LIKE 'join\_%'),
  group_id          text        NOT NULL,
  secret_hash       bytea       NOT NULL,
  trust_bundle_hash bytea       NOT NULL,
  created_by        text        NOT NULL,
  expires_at        timestamptz NOT NULL,
  used_at           timestamptz,
  used_by_broker_id text,
  created_at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, group_id) REFERENCES broker_groups (workspace_id, id)
);
SELECT kelso_workspace_table('broker_join_tokens');

CREATE TABLE broker_sessions (
  workspace_id     text        NOT NULL,
  id               text        NOT NULL CHECK (id LIKE 'bss\_%'),
  broker_id        text        NOT NULL,
  gateway_instance text        NOT NULL,
  connected_at     timestamptz NOT NULL DEFAULT now(),
  heartbeat_at     timestamptz NOT NULL DEFAULT now(),
  disconnected_at  timestamptz,
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, broker_id) REFERENCES brokers (workspace_id, id)
);
SELECT kelso_workspace_table('broker_sessions');

-- The workspace's broker CA (06 Registration): Ed25519, issues the 24 h broker client certificates. One per workspace.
CREATE TABLE broker_cas (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  cert_der     bytea       NOT NULL,
  key_enc      bytea       NOT NULL,
  key_wdek     bytea       NOT NULL,
  key_kref     text        NOT NULL,
  not_after    timestamptz NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id)
);
SELECT kelso_workspace_table('broker_cas');

-- Signed grant keysets (06 Gateway keys): COSE_Sign1 documents, seq strictly increasing per workspace; each is signed
-- by the previous grant key so a broker can follow the chain from its pinned keyset.
CREATE TABLE broker_keysets (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  seq          bigint      NOT NULL CHECK (seq > 0),
  document     bytea       NOT NULL,
  doc_hash     bytea       NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, seq)
);
SELECT kelso_workspace_table('broker_keysets');

-- -------------------------------------------------------------------------------------------------------------------
-- Connections
-- -------------------------------------------------------------------------------------------------------------------

--   broker_id         the broker that holds the connection's record (06 Broker-local state): a connection lives in
--                     exactly one broker's store, and routing sends its executions there. NULL until a broker reports
--                     the record (tunnel-created connections name it at creation, locally created ones when the
--                     broker's StateReport lists them);
--   record            the broker's stored connection record (dCBOR, api/cddl/broker-local.cddl) as last reported or
--                     applied: the base of the full record a NARROW proposal carries. Records hold no secrets.
--                     record_digest says whether it is current;
--   former_labels     a renamed connection's earlier labels. They stay reserved like a removed connection's label:
--                     token constraints and agent configs that name a label must not reach a new connection that takes
--                     it;
--   health            what the broker's last identity probe of the credential said: each put, rotate and OAuth
--                     completion probes the account before the broker stores it, and "Check now" probes the stored
--                     credential. health_checked_at is when that last happened (NULL: never, so health is 'unknown');
--                     health_code is the refusal or problem code when it failed, '' otherwise;
--   app_state         the last state the gateway announced to client apps (13 Events, connection.state.changed), so a
--                     change is announced once, by whichever gateway instance sees it first. NULL until the first
--                     sweep after the connection appears, which announces nothing;
--   account_kind      the identity probe's account kind; NULL when the connector doesn't say, which counts as a person;
--   account_context   its display context (Slack's workspace);
--   account_admin     the probe found the account to be the service's administrator (a Mattermost system admin): a
--                     warning on the connection, never a refusal. Like account_label, the account_* columns describe
--                     the pinned account only and are dropped when it changes.
CREATE TABLE connections (
  workspace_id          text        NOT NULL,
  id                    text        NOT NULL CHECK (id LIKE 'con\_%'),
  label                 text        NOT NULL,
  connector             text        NOT NULL,
  connector_major       integer     NOT NULL,
  connector_version     text        NOT NULL DEFAULT '',           -- manifest version the broker reported
  scope                 text        NOT NULL DEFAULT 'shared' CHECK (scope IN ('shared', 'personal')),
  owner_user_id         text,
  broker_group_id       text        NOT NULL,
  config                jsonb       NOT NULL DEFAULT '{}'::jsonb,  -- non-secret, fence-shaping
  fence                 jsonb       NOT NULL DEFAULT '{}'::jsonb,  -- resolved fence as the broker reported it
  env                   text,
  -- pending: reported by a broker as applied_locally, not adopted yet (calls refused with connection_pending).
  status                text        NOT NULL DEFAULT 'pending'
                                    CHECK (status IN ('pending', 'active', 'disabled', 'removed')),
  health                text        NOT NULL DEFAULT 'unknown'
                                    CHECK (health IN ('ok', 'failing', 'offline', 'unknown')),
  origin                text        NOT NULL CHECK (origin IN ('tunnel', 'local')),
  requested_ceiling     jsonb,                                     -- what the gateway proposed (tunnel-created)
  stored_ceiling        jsonb,  -- what the broker stored (possibly clipped), from StateReport
  record_digest         bytea,                                     -- SHA-256 of the broker's dCBOR record
  account_id            text,                                      -- pinned service account, as the broker reported it
  account_label         text,
  app_client_id         text,                                      -- OAuth app client id in the app slot (not secret)
  preset_hint           text,                                      -- applied_locally: the operator's --preset
  adopted_by            text,
  adopted_at            timestamptz,
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  broker_id             text,
  record                bytea,
  former_labels         text[]      NOT NULL DEFAULT '{}',
  health_checked_at     timestamptz,
  health_code           text        NOT NULL DEFAULT '',
  app_state             text        CHECK (app_state IN ('ok', 'unchecked', 'no_access', 'sign_in_expired',
                                                         'disconnected', 'unavailable', 'removed')),
  account_kind          text        CHECK (account_kind IN ('person', 'bot')),
  account_context       text,
  account_admin         boolean     NOT NULL DEFAULT false,
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, label),
  FOREIGN KEY (workspace_id, owner_user_id) REFERENCES users (workspace_id, id),
  FOREIGN KEY (workspace_id, broker_group_id) REFERENCES broker_groups (workspace_id, id),
  CHECK (scope = 'shared' OR owner_user_id IS NOT NULL),
  CONSTRAINT connections_broker FOREIGN KEY (workspace_id, broker_id) REFERENCES brokers (workspace_id, id)
);
SELECT kelso_workspace_table('connections');
CREATE INDEX connections_broker ON connections (workspace_id, broker_id) WHERE broker_id IS NOT NULL;

CREATE TABLE connection_members (
  workspace_id  text        NOT NULL,
  id            text        NOT NULL CHECK (id LIKE 'cmb\_%'),
  connection_id text        NOT NULL,
  principal_id  text,
  role_id       text,
  access        text        NOT NULL CHECK (access IN ('read', 'read_write', 'admin')),
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id),
  FOREIGN KEY (workspace_id, role_id) REFERENCES roles (workspace_id, id),
  CHECK ((principal_id IS NULL) <> (role_id IS NULL))
);
SELECT kelso_workspace_table('connection_members');

-- A connection's scope never changes once it is out of 'pending', and a personal connection keeps its owner: whoever
-- could turn a personal connection shared (or hand it to someone else) could reach its content. A pending connection
-- (one a broker created locally) gets its scope and owner when an admin adopts it, before anyone can use it, and no
-- connection goes back to 'pending', which would open its scope and owner again. Adoption re-checks the members the
-- pending connection already has: it can't make the connection personal while anyone but the new owner (or any
-- role) is a member, the rule kelso_personal_members_owner_only keeps for later writes.
-- +goose StatementBegin
CREATE FUNCTION kelso_connection_scope_fixed() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.status = 'pending' THEN
    IF NEW.scope = 'personal' AND EXISTS (SELECT 1 FROM connection_members m
        WHERE m.workspace_id = NEW.workspace_id AND m.connection_id = NEW.id
          AND (m.role_id IS NOT NULL OR m.principal_id IS DISTINCT FROM NEW.owner_user_id)) THEN
      RAISE EXCEPTION 'a personal connection''s members are its owner only' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.status = 'pending' THEN
    RAISE EXCEPTION 'a connection can''t go back to pending' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.scope IS DISTINCT FROM OLD.scope THEN
    RAISE EXCEPTION 'connections.scope can''t change after creation' USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.scope = 'personal' AND NEW.owner_user_id IS DISTINCT FROM OLD.owner_user_id THEN
    RAISE EXCEPTION 'a personal connection''s owner can''t change' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_connection_scope_fixed() FROM PUBLIC;
CREATE TRIGGER connections_scope_fixed BEFORE UPDATE OF scope, owner_user_id, status ON connections
  FOR EACH ROW EXECUTE FUNCTION kelso_connection_scope_fixed();

-- A personal connection's members are its owner only: no role, no other principal. The trigger runs as the caller
-- (kelso_app) inside its workspace, so it reads the connection under the same RLS scope as the write. It reads the
-- connection FOR SHARE, which conflicts with an update of its scope or owner: an adoption as personal and a new
-- member, in concurrent transactions, never both commit (the member's foreign key alone takes FOR KEY SHARE, which
-- doesn't conflict with that update). Whichever comes second waits and sees the other's committed row.
-- +goose StatementBegin
CREATE FUNCTION kelso_personal_members_owner_only() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  c_scope text;
  c_owner text;
BEGIN
  SELECT scope, owner_user_id INTO c_scope, c_owner FROM connections
    WHERE workspace_id = NEW.workspace_id AND id = NEW.connection_id FOR SHARE;
  IF c_scope = 'personal' AND (NEW.role_id IS NOT NULL OR NEW.principal_id IS DISTINCT FROM c_owner) THEN
    RAISE EXCEPTION 'a personal connection''s members are its owner only' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_personal_members_owner_only() FROM PUBLIC;
CREATE TRIGGER connection_members_personal_owner_only BEFORE INSERT OR UPDATE ON connection_members
  FOR EACH ROW EXECUTE FUNCTION kelso_personal_members_owner_only();

-- Only for gateway-sealed broker pools; opaque to the gateway (encrypted by the broker pool).
CREATE TABLE credentials_sealed (
  workspace_id    text        NOT NULL,
  id              text        NOT NULL CHECK (id LIKE 'crd\_%'),
  connection_id   text        NOT NULL,
  slot            text        NOT NULL,
  version         integer     NOT NULL,
  ciphertext      bytea       NOT NULL,
  wrapped_dek     bytea       NOT NULL,
  key_ref         text        NOT NULL,
  aad_version     integer     NOT NULL,
  credential_head bytea       NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, connection_id, slot, version),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id)
);
SELECT kelso_workspace_table('credentials_sealed');

-- A connection's activity for its health view: the last call that worked, the last one that failed, and what the
-- gateway learned about its credential. The call pipeline writes it in the transaction that appends the call's audit
-- entry, so every outcome here has an entry the log holds (last_error_call names it; the entry records the code,
-- refusal and op, not the detail). Nothing here is secret: codes, the safe detail of a *kelso.Error as the caller's
-- problem response carried it (a rule id, a field path, a refusal code; never values), an op name and times.
--
--   last_ok_at             the last call that completed; written at most once a minute (connection_activity_ok)
--   last_error_*           the last call that failed after the policy decision: its problem code, safe detail,
--                          broker refusal code, op and call id; a failure of the same code within 5 seconds of the
--                          last one, with no success since, isn't written (connection_activity_error)
--   rate_limited_until     when the last rate_limited answer said to retry (the service's or the broker's budget)
--   credential_source      how the credential in the default slot was last set through the gateway: pasted (sealed
--                          from the admin or the CLI) or oauth (a sign-in); '' when unknown (set on the broker host)
--   credential_expires_at  the expiry the broker reported for that credential (an OAuth access token's, which the
--                          broker renews when it holds a refresh token); NULL when it reported none
CREATE TABLE connection_activity (
  workspace_id          text        NOT NULL,
  connection_id         text        NOT NULL,
  last_ok_at            timestamptz,
  last_error_at         timestamptz,
  last_error_code       text        NOT NULL DEFAULT '' CHECK (length(last_error_code) <= 64),
  last_error_detail     text        NOT NULL DEFAULT '' CHECK (length(last_error_detail) <= 200),
  last_error_refusal    text        NOT NULL DEFAULT '' CHECK (length(last_error_refusal) <= 64),
  last_error_op         text        NOT NULL DEFAULT '' CHECK (length(last_error_op) <= 160),
  last_error_call       text        NOT NULL DEFAULT '' CHECK (length(last_error_call) <= 64),
  rate_limited_until    timestamptz,
  credential_source     text        NOT NULL DEFAULT '' CHECK (credential_source IN ('', 'pasted', 'oauth')),
  credential_expires_at timestamptz,
  PRIMARY KEY (workspace_id, connection_id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('connection_activity');

-- Which poll budget a connection's polls draw on, as its broker reported it (tunnel.proto BudgetShare; 23 Cadence,
-- budgets and backoff). The connections of one service app share the app's rate limit (Slack: per app and
-- workspace); the broker learns a connection's app from its stream (the socket's hello) and from then on its polls
-- draw on the app's one budget. Admission counts the sources of every connection with the same share against it,
-- and the health and watch views say so. A row exists only while the connection shares a budget.
--
--   share       the broker's opaque key (hex SHA-256 over the connector id and the app id): equal for the
--               connections that share a budget, and carrying no service id
--   broker_id   the broker that reported it (the connection's holder then)
CREATE TABLE connection_budget_shares (
  workspace_id  text        NOT NULL,
  connection_id text        NOT NULL,
  share         text        NOT NULL CHECK (share ~ '^[0-9a-f]{64}$'),
  broker_id     text        NOT NULL,
  updated_at    timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, connection_id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('connection_budget_shares');
CREATE INDEX connection_budget_shares_share ON connection_budget_shares (workspace_id, share);

-- OAuth sign-ins the gateway began and how they ended (06 OAuth apps: Signing in from the CLI), so the principal
-- that began one reads its outcome (getConnectionOAuthFlow) whichever gateway instance received the service's answer,
-- and after a restart. A row is short-lived: the state lives 10 minutes, the outcome is kept 10 minutes after, then
-- the sweep deletes it. Nothing secret is stored: the OAuth state only as its SHA-256 (the callback finds the flow by
-- it), no code, no token; result and reason are the result page's codes.
CREATE TABLE oauth_flows (
  workspace_id  text        NOT NULL REFERENCES workspaces (workspace_id),
  flow_id       text        NOT NULL CHECK (flow_id LIKE 'oaf\_%'),  -- oaf_ and 22 base64url characters
  principal_id  text        NOT NULL,                                -- who began it: only they read it
  connection_id text        NOT NULL,
  state_hash    bytea       NOT NULL,                                -- SHA-256 of the OAuth state
  scopes        text[]      NOT NULL DEFAULT '{}',  -- what the broker asked the service for (oauth.begin's answer)
  expires_at    timestamptz NOT NULL,                                -- the state's expiry
  created_at    timestamptz NOT NULL,
  result        text        CHECK (result IN ('connected', 'denied', 'refused', 'error')),
  reason        text,  -- a code (^[a-z][a-z0-9_]{0,63}$): the gateway writes only its own
  done_at       timestamptz,
  -- A denial the provider sent to an instance that didn't hand out the state: nothing checked the state (it isn't
  -- consumed there), so the outcome holds only until a checked one arrives (OAuthFlowFinish).
  provisional   boolean     NOT NULL DEFAULT false,
  CHECK ((result IS NULL) = (done_at IS NULL)),
  CHECK (NOT provisional OR result = 'denied'),
  CHECK (result IS NOT NULL OR reason IS NULL),
  PRIMARY KEY (workspace_id, flow_id)
);
SELECT kelso_workspace_table('oauth_flows');
CREATE UNIQUE INDEX oauth_flows_state ON oauth_flows (workspace_id, state_hash);
CREATE INDEX oauth_flows_expires ON oauth_flows (workspace_id, expires_at);

-- Kept items (pkg/manifest keep.go). A write op whose manifest declares keep made an item the service ends by itself at
-- a time unless something renews it (a Slack draft scheduled far ahead posts at its time). The pipeline records the
-- item when the call succeeds; the keeper (gateway/internal/keeper) runs the renew op on it from renew_at on, through
-- the ordinary grant path, until a renewal succeeds, which replaces the row with the renewed item's. A call of an op
-- declaring unkeep (sending or deleting the draft) deletes the row, as does a renewal that finds the item gone.
--
-- chain and family_id are the creating requester's, kept across renewals: the keeper renews as that requester while
-- the chain's lineage holds, else as the keeper principal, which only ever renews the rows here. next_try is when the
-- keeper may run it next (renew_at at first; later after a failure, or a claim's lease); attempts and last_error
-- count and name the failures since the last success (a problem code, never content); notified_at is when the owner
-- was last told of them. input is the renew op's input: ids, never content.
CREATE TABLE kept_items (
  workspace_id  text        NOT NULL,
  connection_id text        NOT NULL,
  op            text        NOT NULL,  -- the renew op's id
  item          text        NOT NULL,  -- the item's id (keep.id)
  input         jsonb       NOT NULL,  -- the renew op's input
  renew_at      timestamptz NOT NULL,
  next_try      timestamptz NOT NULL,
  call_id       text        NOT NULL,  -- the call that made the item (or renewed it last)
  chain         text[]      NOT NULL CHECK (cardinality(chain) BETWEEN 1 AND 8),
  family_id     text,                  -- the creating token family; NULL for a web session
  attempts      integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  last_error    text,
  notified_at   timestamptz,
  created_at    timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, connection_id, op, item),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id)
);
SELECT kelso_workspace_table('kept_items');
CREATE INDEX kept_items_due ON kept_items (workspace_id, next_try);

-- -------------------------------------------------------------------------------------------------------------------
-- Policy
-- -------------------------------------------------------------------------------------------------------------------

-- Every change creates an immutable version (07 Policy lifecycle): kelso_app may insert versions but never update or
-- delete them. The active version is a pointer (policy_active); a rollback is a pointer change, never an edit or a
-- delete.
--   format  how the document's masking section reads (gateway/internal/policy/legacy.go). 2, the format written: data
--           rules and locks. 1: a masking section that is kept as stored and not interpreted. A format 2 version that
--           doesn't read with its hash is refused, so a stricter check in a later release never leaves its locks
--           silently uninterpreted.
CREATE TABLE policy_versions (
  workspace_id     text        NOT NULL REFERENCES workspaces (workspace_id),
  id               text        NOT NULL CHECK (id LIKE 'pol\_%'),
  version          integer     NOT NULL,
  hash             bytea       NOT NULL,             -- SHA-256 of the canonical document (grant dec.pv)
  document         jsonb       NOT NULL,
  source           text        NOT NULL DEFAULT '',  -- the YAML as written
  author_id        text        NOT NULL,
  widening         boolean     NOT NULL DEFAULT false,
  signed_bundle_id text,
  created_at       timestamptz NOT NULL DEFAULT now(),
  format           smallint    NOT NULL DEFAULT 2 CHECK (format IN (1, 2)),
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, version),
  UNIQUE (workspace_id, hash)
);
SELECT kelso_workspace_table('policy_versions');
REVOKE UPDATE, DELETE ON policy_versions FROM kelso_app;

CREATE TABLE policy_active (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  version_id   text        NOT NULL,
  updated_by   text        NOT NULL,
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id),
  FOREIGN KEY (workspace_id, version_id) REFERENCES policy_versions (workspace_id, id)
);
SELECT kelso_workspace_table('policy_active');
REVOKE DELETE ON policy_active FROM kelso_app;

-- Gateways cache the compiled policy per workspace and drop the cache on this notification (07 Performance). The
-- payload is the workspace id only.
-- +goose StatementBegin
CREATE FUNCTION kelso_policy_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('kelso_policy', NEW.workspace_id);
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_policy_notify() FROM PUBLIC;
CREATE TRIGGER policy_active_notify
  AFTER INSERT OR UPDATE ON policy_active
  FOR EACH ROW EXECUTE FUNCTION kelso_policy_notify();

-- The owner's own policy entry for a personal connection (14 Personal connections). The effective policy is this entry
-- narrowed by the workspace-wide document. An entry is replaced, never deleted: an owner who wants the workspace's
-- settings back writes an empty entry, so the version keeps counting and an If-Match never matches an older entry
-- again.
CREATE TABLE connection_policies (
  workspace_id  text        NOT NULL,
  connection_id text        NOT NULL,
  version       integer     NOT NULL DEFAULT 1 CHECK (version > 0),
  document      jsonb       NOT NULL,
  updated_by    text        NOT NULL,
  updated_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, connection_id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id),
  FOREIGN KEY (workspace_id, updated_by) REFERENCES users (workspace_id, id)
);
SELECT kelso_workspace_table('connection_policies');
REVOKE DELETE ON connection_policies FROM kelso_app;

-- Only a personal connection has an entry, and only its owner writes it: an admin who could write it could widen what
-- the member's connection lets through. The service checks it first (problem personal_connection); the trigger refuses
-- a write unless the connection is personal, updated_by is its owner, and the transaction declared that same user as
-- its actor (set_config('kelso.actor', …, true), which the service does for the owner it checked, just before the
-- write). So a code path that names the owner in updated_by without acting as the owner is refused; a compromised
-- gateway, which can set the actor itself, is not stopped here. The trigger runs as the caller (kelso_app) inside its
-- workspace and reads the connection FOR SHARE, which conflicts with a change of its scope or owner.
-- +goose StatementBegin
CREATE FUNCTION kelso_connection_policy_owner() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  c_scope text;
  c_owner text;
BEGIN
  SELECT scope, owner_user_id INTO c_scope, c_owner FROM connections
    WHERE workspace_id = NEW.workspace_id AND id = NEW.connection_id FOR SHARE;
  IF c_scope IS DISTINCT FROM 'personal' OR NEW.updated_by IS DISTINCT FROM c_owner
     OR NEW.updated_by IS DISTINCT FROM nullif(current_setting('kelso.actor', true), '') THEN
    RAISE EXCEPTION 'only a personal connection''s owner writes its policy entry' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_connection_policy_owner() FROM PUBLIC;
CREATE TRIGGER connection_policies_owner BEFORE INSERT OR UPDATE ON connection_policies
  FOR EACH ROW EXECUTE FUNCTION kelso_connection_policy_owner();

-- An owner's entry changes the effective policy of the connection: gateways drop their cached policy on the same
-- channel as an activation (payload the workspace id only).
-- +goose StatementBegin
CREATE FUNCTION kelso_connection_policy_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('kelso_policy', NEW.workspace_id);
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_connection_policy_notify() FROM PUBLIC;
CREATE TRIGGER connection_policies_notify AFTER INSERT OR UPDATE ON connection_policies
  FOR EACH ROW EXECUTE FUNCTION kelso_connection_policy_notify();

-- -------------------------------------------------------------------------------------------------------------------
-- Approvals
-- -------------------------------------------------------------------------------------------------------------------

-- connection_id is NULL for a change held for the workspace (the two-person rule, the confirmation settings, a first
-- passkey under the floor passkey, what the identity provider must prove): only those internal ops may be held without
-- a connection. result_code is how an approval ended, ran or not: the refusal code of a failed re-decision or execution
-- (policy_denied, broker_refused, …) next to the human-readable result_summary, never content.
CREATE TABLE approvals (
  workspace_id   text        NOT NULL,
  id             text        NOT NULL CHECK (id LIKE 'apr\_%'),
  call_id        text        NOT NULL,
  requester_leaf text        NOT NULL,
  requester_root text        NOT NULL,
  chain          text[]      NOT NULL,                      -- principal ids, root first
  chain_hash     bytea       NOT NULL,
  family_id      text        NOT NULL,
  session_id     text,
  connection_id  text,
  op             text        NOT NULL,                      -- op@version, or http.raw
  tier           text        NOT NULL CHECK (tier IN ('op', 'mcp', 'http', 'graphql')),
  action         text        NOT NULL DEFAULT 'call' CHECK (action IN ('call', 'detokenize', 'release')),
  dh             bytea       NOT NULL,
  rh             bytea,
  bind           jsonb       NOT NULL DEFAULT '{}'::jsonb,
  bh             jsonb       NOT NULL DEFAULT '{}'::jsonb,
  n              integer     NOT NULL DEFAULT 1,
  effects        text[]      NOT NULL DEFAULT '{}',
  critical       boolean     NOT NULL DEFAULT false,
  summary        text        NOT NULL,
  preview        jsonb       NOT NULL DEFAULT '{}'::jsonb,  -- masked
  context        jsonb       NOT NULL DEFAULT '{}'::jsonb,
  input_enc      bytea,                                     -- sealed op input; deleted at every terminal state
  input_wdek     bytea,
  input_kref     text,
  rules          text[]      NOT NULL DEFAULT '{}',
  policy_version bytea       NOT NULL,
  approvers      jsonb       NOT NULL,                      -- intersection of all asking rules
  quorum         integer     NOT NULL DEFAULT 1,
  status         text        NOT NULL DEFAULT 'pending' CHECK (status IN (
                   'pending', 'approved', 'denied', 'expired', 'cancelled',
                   'executing', 'executed', 'failed', 'unknown')),
  broker_id      text,                                      -- the broker named in the signed statement
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  decided_at     timestamptz,
  executed_at    timestamptz,
  result_summary text,
  result_code    text,
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id),
  CONSTRAINT approvals_workspace_ops CHECK (connection_id IS NOT NULL OR op IN (
    'kelso.policy.activate@1', 'kelso.settings.team@1', 'kelso.team.member@1', 'kelso.settings.confirmations@1',
    'kelso.passkey.enrol@1', 'kelso.settings.idp@1'))
);
SELECT kelso_workspace_table('approvals');
CREATE INDEX approvals_pending ON approvals (workspace_id, requester_root, dh) WHERE status = 'pending';
-- Listing newest first with a (created_at, id) cursor, and the per-principal cap on pending approvals.
CREATE INDEX approvals_created ON approvals (workspace_id, created_at DESC, id DESC);
CREATE INDEX approvals_pending_leaf ON approvals (workspace_id, requester_leaf) WHERE status = 'pending';
-- Sweeps: due expiries and approvals left executing by a restart.
CREATE INDEX approvals_open ON approvals (workspace_id, expires_at)
  WHERE status IN ('pending', 'approved', 'executing');

-- Approval statements built for signing (06 Approval statement); (approval_id, nonce) is consumed once. A statement a
-- client app built (POST /v1/approvals/{id}/client-statement) names the app and the person it was built for: only that
-- app's decision for that person consumes it, never a statement kelso's page built (both NULL).
CREATE TABLE approval_statements (
  workspace_id text        NOT NULL,
  approval_id  text        NOT NULL,
  nonce        bytea       NOT NULL,
  statement    bytea       NOT NULL,  -- dCBOR st (or batch)
  batch_index  integer,
  broker_id    text        NOT NULL,
  iat          timestamptz NOT NULL,
  exp          timestamptz NOT NULL,
  n            integer     NOT NULL,
  grants_used  integer     NOT NULL DEFAULT 0,
  consumed_at  timestamptz,
  client_app   text        CHECK (client_app LIKE 'app\_%'),
  client_user  text        CHECK (client_user LIKE 'usr\_%'),
  PRIMARY KEY (workspace_id, approval_id, nonce),
  FOREIGN KEY (workspace_id, approval_id) REFERENCES approvals (workspace_id, id),
  CHECK (grants_used <= n),
  CONSTRAINT approval_statements_client CHECK ((client_app IS NULL) = (client_user IS NULL))
);
SELECT kelso_workspace_table('approval_statements');

-- A decision a client app signed (35 Client approvals) names the app in via_app and the step-up methods the app
-- reported in step_up, which the re-decision at execution checks against the policy then.
CREATE TABLE approval_decisions (
  workspace_id   text        NOT NULL,
  id             text        NOT NULL CHECK (id LIKE 'apd\_%'),
  approval_id    text        NOT NULL,
  by_principal   text        NOT NULL,
  level          text        NOT NULL,
  verdict        text        NOT NULL CHECK (verdict IN ('approve', 'deny')),
  comment        text,
  statement      bytea,  -- st as signed
  evidence       bytea,  -- dCBOR evidence (assertion)
  credential_id  bytea,  -- passkey credential id
  preview_opened boolean     NOT NULL DEFAULT false,
  preview_ms     integer,
  at             timestamptz NOT NULL DEFAULT now(),
  via_app        text        CHECK (via_app LIKE 'app\_%'),
  step_up        text[],
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, approval_id) REFERENCES approvals (workspace_id, id),
  CONSTRAINT approval_decisions_via_app_step_up CHECK ((via_app IS NULL) = (step_up IS NULL))
);
SELECT kelso_workspace_table('approval_decisions');
CREATE INDEX approval_decisions_approval ON approval_decisions (workspace_id, approval_id, at);

-- Approval notifications (ADR-0054): one destination per user and workspace, where the gateway tells the user that
-- approvals wait for them (a Telegram bot, an ntfy topic or a Standard Webhooks endpoint). The destination (bot
-- token, chat id, topic, URLs, webhook secret) is one JSON value sealed under the workspace data key with a fresh
-- DEK (dest_*; re-wrapped by the ADR-0053 job as notify_settings.dest). hint is what the API shows of it.
--
-- The dispatch state is kept on the same row: which pending approvals a notification already covered
-- (notified_ids), the open notification's delivery id (receipt, for the follow-up), the rate limit (last_sent_at),
-- the reminder, the retry backoff, and a lease (lease_until) so that only one gateway instance dispatches a user at
-- a time. A destination that refused delivery more than once in a row (401/403 or 404: the bot token or access token
-- was revoked, the chat or topic is gone) is failing: the dispatcher stops sending to it until the user changes the
-- destination or a test notification gets through. No content of an approval is ever stored here.
CREATE TABLE notify_settings (
  workspace_id  text        NOT NULL,
  user_id       text        NOT NULL,
  kind          text        NOT NULL CHECK (kind IN ('telegram', 'ntfy', 'webhook')),
  enabled       boolean     NOT NULL DEFAULT true,
  detail        text        NOT NULL DEFAULT 'minimal' CHECK (detail IN ('minimal', 'names')),
  reminder_secs integer     NOT NULL DEFAULT 0 CHECK (reminder_secs = 0 OR reminder_secs BETWEEN 300 AND 86400),
  follow_up     boolean     NOT NULL DEFAULT false,
  hint          text        NOT NULL DEFAULT '' CHECK (length(hint) <= 120),
  dest_enc      bytea       NOT NULL,
  dest_wdek     bytea       NOT NULL,
  dest_kref     text        NOT NULL,
  notified_ids  text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(notified_ids) <= 1000),
  receipt       text        NOT NULL DEFAULT '' CHECK (length(receipt) <= 128),
  last_sent_at  timestamptz,
  reminder_due  timestamptz,
  last_ok_at    timestamptz,
  last_error    text        NOT NULL DEFAULT '' CHECK (length(last_error) <= 64),
  failures      integer     NOT NULL DEFAULT 0 CHECK (failures >= 0),
  retry_at      timestamptz,
  lease_until   timestamptz,
  last_test_at  timestamptz,
  created_at    timestamptz NOT NULL,
  updated_at    timestamptz NOT NULL,
  failing       boolean     NOT NULL DEFAULT false,
  PRIMARY KEY (workspace_id, user_id),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('notify_settings');

-- A destination the user entered and kelso sealed, waiting to be put in use by a stepped-up PUT that names its id.
-- The secret never travels in the stepped-up request (whose canonical form the step-up challenge keeps in the clear
-- and the CLI hand-off page shows): it is staged here first, inert, sealed the same way (dest_*; re-wrapped as
-- notify_staged.dest), and lives 15 minutes. One per user: staging again replaces it.
CREATE TABLE notify_staged (
  workspace_id text        NOT NULL,
  user_id      text        NOT NULL,
  id           text        NOT NULL CHECK (id LIKE 'nds\_%' AND length(id) <= 64),
  kind         text        NOT NULL CHECK (kind IN ('telegram', 'ntfy', 'webhook')),
  hint         text        NOT NULL DEFAULT '' CHECK (length(hint) <= 120),
  dest_enc     bytea       NOT NULL,
  dest_wdek    bytea       NOT NULL,
  dest_kref    text        NOT NULL,
  created_at   timestamptz NOT NULL,
  expires_at   timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, user_id),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('notify_staged');

-- -------------------------------------------------------------------------------------------------------------------
-- Change sets and setup modes
-- -------------------------------------------------------------------------------------------------------------------

-- Agent-driven setup (30 Agent-driven setup). A change set is a list of admin requests an agent with admin:propose
-- proposed, stored with the gateway's own diff and the digest the owner's one touch is bound to; or the log of a setup
-- mode, one item per admin change the named agent made in it. Items keep what they made (ref) and how to undo them,
-- never a response body: a join token's secret is shown once and not stored.
CREATE TABLE change_sets (
  workspace_id  text        NOT NULL,
  id            text        NOT NULL CHECK (id LIKE 'chs\_%' AND length(id) <= 64),
  kind          text        NOT NULL CHECK (kind IN ('proposal', 'setup_mode')),
  -- confirmed: claimed by a confirmation and being applied; applied or failed once applying ended (a set left
  -- confirmed past the apply timeout (changeset.Config.ApplyTimeout) was interrupted and is reported failed).
  status        text        NOT NULL CHECK (status IN ('proposed', 'confirmed', 'applied', 'failed', 'denied',
                                                       'expired', 'superseded', 'open', 'ended', 'undone')),
  title         text        NOT NULL CHECK (length(title) <= 200),
  notes         text        NOT NULL DEFAULT '' CHECK (length(notes) <= 4000),
  proposer_id   text        NOT NULL,
  proposer_root text        NOT NULL,
  proposer_name text        NOT NULL DEFAULT '',
  base          text        NOT NULL DEFAULT '',
  digest        bytea       NOT NULL,
  summary       text        NOT NULL,
  loosens       boolean     NOT NULL DEFAULT false,
  follow_ups    jsonb       NOT NULL DEFAULT '[]'::jsonb,
  -- The policy versions active before and after the set was applied (ids), for Undo all's rollback.
  policy_before text,
  policy_after  text,
  created_at    timestamptz NOT NULL,
  expires_at    timestamptz,
  decided_by    text,
  decided_at    timestamptz,
  superseded_by text,
  setup_mode_id text,
  PRIMARY KEY (workspace_id, id)
);
SELECT kelso_workspace_table('change_sets');
CREATE INDEX change_sets_created ON change_sets (workspace_id, created_at DESC, id DESC);

CREATE TABLE change_set_items (
  workspace_id   text        NOT NULL,
  change_set_id  text        NOT NULL,
  idx            integer     NOT NULL CHECK (idx >= 0),
  method         text        NOT NULL CHECK (method IN ('POST', 'PUT', 'PATCH', 'DELETE')),
  path           text        NOT NULL CHECK (length(path) <= 512),
  route          text        NOT NULL,
  kind           text        NOT NULL,
  body           jsonb,
  diff           jsonb       NOT NULL,
  status         text        NOT NULL CHECK (status IN ('pending', 'applied', 'failed', 'skipped', 'undone')),
  problem        text        NOT NULL DEFAULT '',
  problem_detail text        NOT NULL DEFAULT '' CHECK (length(problem_detail) <= 1000),
  ref            text        NOT NULL DEFAULT '',
  undo           text        NOT NULL
                             CHECK (undo IN ('policy', 'disable_connection', 'revoke_join_token', 'rename_back',
                                                     'manual')),
  -- What the item replaced, for its undo: a renamed connection's label before the rename.
  prior          text        NOT NULL DEFAULT '' CHECK (length(prior) <= 200),
  at             timestamptz,
  PRIMARY KEY (workspace_id, change_set_id, idx),
  FOREIGN KEY (workspace_id, change_set_id) REFERENCES change_sets (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('change_set_items');

-- A setup mode: one named agent (its token families and their descendants: any chain that holds the agent) applies
-- admin changes as the person who opened it, until expires_at. The checks made on every use keep what they compare
-- with: the opener's web session, and a digest of the opener's passkeys (a change of them ends the mode).
CREATE TABLE setup_modes (
  workspace_id    text        NOT NULL,
  id              text        NOT NULL CHECK (id LIKE 'stm\_%' AND length(id) <= 64),
  agent_id        text        NOT NULL,
  agent_name      text        NOT NULL DEFAULT '',
  opened_by       text        NOT NULL,
  opener_session  text        NOT NULL,
  opener_scopes   text[]      NOT NULL DEFAULT '{}',
  opener_roles    text[]      NOT NULL DEFAULT '{}',
  passkeys_digest bytea       NOT NULL,
  change_set_id   text        NOT NULL,
  opened_at       timestamptz NOT NULL,
  expires_at      timestamptz NOT NULL,
  ended_at        timestamptz,
  end_reason      text        CHECK (end_reason IN ('ended', 'expired', 'signed_out', 'agent_ended',
                                                    'confirmation_changed')),
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, change_set_id) REFERENCES change_sets (workspace_id, id)
);
SELECT kelso_workspace_table('setup_modes');
-- At most one open mode per workspace.
CREATE UNIQUE INDEX setup_modes_open ON setup_modes (workspace_id) WHERE ended_at IS NULL;

-- -------------------------------------------------------------------------------------------------------------------
-- Subscriptions and the event queue (23 Subscriptions and delivery)
-- -------------------------------------------------------------------------------------------------------------------

-- Service content is bounded here: queued events are encrypted under a per-subscription data key (key_wdek under the
-- workspace's event-queue KEK) and deleted at ack, at expiry or with their subscription.
--
-- app is the registered app in the creating chain: an agent an app minted owns its subscriptions under its own client
-- (agt_…), so the client alone doesn't name the app. '' for none.
CREATE TABLE subscriptions (
  workspace_id      text        NOT NULL,
  id                text        NOT NULL CHECK (id LIKE 'sub\_%'),
  name              text        NOT NULL DEFAULT '',
  root_principal_id text        NOT NULL,  -- owning chain: root and top client (core.ChainOwner)
  client            text        NOT NULL,
  reader_session_id text,  -- the work session deliveries raise (23 Taint)
  content           text        NOT NULL DEFAULT 'full' CHECK (content IN ('full', 'none')),
  system_types      text[]      NOT NULL DEFAULT '{}',
  ttl_s             integer     NOT NULL DEFAULT 259200 CHECK (ttl_s BETWEEN 3600 AND 604800),
  key_wdek          bytea       NOT NULL,  -- the subscription's data key, wrapped (purpose event-queue)
  key_kref          text        NOT NULL,
  next_position     bigint      NOT NULL DEFAULT 1 CHECK (next_position >= 1),
  delivered_through bigint      NOT NULL DEFAULT 0 CHECK (delivered_through >= 0),  -- last position delivered
  acked_through     bigint      NOT NULL DEFAULT 0 CHECK (acked_through >= 0),
  stream_epoch      bigint      NOT NULL DEFAULT 0,  -- bumped by each new SSE stream; the old one ends "replaced"
  created_at        timestamptz NOT NULL DEFAULT now(),
  app               text        NOT NULL DEFAULT '' CHECK (app = '' OR app LIKE 'app\_%'),
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, reader_session_id) REFERENCES work_sessions (workspace_id, id),
  CHECK (acked_through <= delivered_through AND delivered_through < next_position)
);
SELECT kelso_workspace_table('subscriptions');
CREATE INDEX subscriptions_owner ON subscriptions (workspace_id, root_principal_id, client);

-- A system event addressed to admins (core.Audience.Admins) is queued for every subscription that added its type
-- and delivered only to a reader holding visibility_scope at delivery time; NULL for everything else.
CREATE TABLE event_queue (
  workspace_id     text        NOT NULL,
  subscription_id  text        NOT NULL,
  position         bigint      NOT NULL CHECK (position >= 1),
  event_id         text        NOT NULL CHECK (event_id LIKE 'evt\_%'),
  type             text        NOT NULL,
  source_id        text,                                          -- empty for system events
  taint            text        NOT NULL CHECK (taint IN ('none', 'base', 'high')),
  body_enc         bytea       NOT NULL,  -- AEAD under the subscription key; AAD binds workspace, subscription, event id
  body_bytes       integer     NOT NULL CHECK (body_bytes >= 0),  -- plaintext size, for the 50 MB limit
  deliveries       integer     NOT NULL DEFAULT 0 CHECK (deliveries >= 0),
  created_at       timestamptz NOT NULL DEFAULT now(),
  expires_at       timestamptz NOT NULL,
  visibility_scope text,
  PRIMARY KEY (workspace_id, subscription_id, position),
  UNIQUE (workspace_id, subscription_id, event_id),
  FOREIGN KEY (workspace_id, subscription_id) REFERENCES subscriptions (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('event_queue');
CREATE INDEX event_queue_expiry ON event_queue (workspace_id, expires_at);

-- Long-polls and SSE streams wait without a database connection (23 Pull and long-poll): one listener per gateway
-- instance hears 'kelso_events' and wakes the waiters of the subscription named in the payload. NOTIFY is
-- transactional, so a waiter wakes only once the events it is woken for are committed and visible. The payload is
-- "<workspace>:<subscription>", ids only, never content. The queue trigger fires once per statement; Postgres folds
-- identical notifications of one transaction into one.
-- +goose StatementBegin
CREATE FUNCTION kelso_event_queue_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('kelso_events', d.workspace_id || ':' || d.subscription_id)
    FROM (SELECT DISTINCT workspace_id, subscription_id FROM kelso_new_events) d;
  RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER event_queue_notify AFTER INSERT ON event_queue
  REFERENCING NEW TABLE AS kelso_new_events
  FOR EACH STATEMENT EXECUTE FUNCTION kelso_event_queue_notify();

-- A new SSE stream (stream_epoch moves) or a deleted subscription wakes the subscription's waiters too, so a replaced
-- stream ends with "event: replaced" and a waiter on a deleted subscription returns at once.
-- +goose StatementBegin
CREATE FUNCTION kelso_subscription_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('kelso_events', OLD.workspace_id || ':' || OLD.id);
  RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER subscription_stream_notify AFTER UPDATE OF stream_epoch ON subscriptions
  FOR EACH ROW WHEN (OLD.stream_epoch IS DISTINCT FROM NEW.stream_epoch)
  EXECUTE FUNCTION kelso_subscription_notify();
CREATE TRIGGER subscription_delete_notify AFTER DELETE ON subscriptions
  FOR EACH ROW EXECUTE FUNCTION kelso_subscription_notify();

CREATE TABLE event_dead_letters (
  workspace_id    text        NOT NULL,
  subscription_id text        NOT NULL,
  event_id        text        NOT NULL CHECK (event_id LIKE 'evt\_%'),
  type            text        NOT NULL,
  source_id       text,
  deliveries      integer     NOT NULL CHECK (deliveries >= 0),
  dead_at         timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, subscription_id, event_id),
  FOREIGN KEY (workspace_id, subscription_id) REFERENCES subscriptions (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('event_dead_letters');
CREATE INDEX event_dead_letters_expiry ON event_dead_letters (workspace_id, expires_at);

-- What a chain was given, for kelso_taint_from (23 Taint): kept 7 days, for that lookup only. chain_hash is
-- SHA-256 over the owning chain's root and client (core.ChainOwner).
CREATE TABLE read_taints (
  workspace_id text        NOT NULL,
  chain_hash   bytea       NOT NULL,
  ref          text        NOT NULL CHECK (ref LIKE 'evt\_%' OR ref LIKE 'itm\_%'),
  taint        text        NOT NULL CHECK (taint IN ('none', 'base', 'high')),
  expires_at   timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, chain_hash, ref)
);
SELECT kelso_workspace_table('read_taints');
CREATE INDEX read_taints_expiry ON read_taints (workspace_id, expires_at);

-- -------------------------------------------------------------------------------------------------------------------
-- Watches and sources (23 Watches, Sources and the broker)
-- -------------------------------------------------------------------------------------------------------------------

-- The gateway's mirror of the source records at the brokers: one per (connection, kind, canonical arguments, root).
--   rate_group         the rate group its polls draw from, and requests_per_poll what one poll needs, for admission
--                      (23 Cadence, budgets and backoff: Σ requests_per_poll ÷ cap_s within the group's poll share);
--   sync               what the brokers still have to be told: propose the record, or remove it;
--   state_reason       the reason code of the state the broker last reported (SourceStatus), and expected_latency_s its
--                      expected latency;
--   failing_since      since when the source has failed without a break (a refusal, or the broker's failing state);
--                      NULL when it works. Its watches pause after a grace period; retries don't reset it;
--   last_batch_at, last_gap_at
--                      when its newest batch and newest gap batch were accepted, kept by the intake in the update that
--                      moves its epoch, so the watch status screens don't scan watch_batches and the values outlive
--                      its pruning. NULL: none accepted yet.
CREATE TABLE sources (
  workspace_id       text        NOT NULL,
  id                 text        NOT NULL CHECK (id LIKE 'src\_%'),
  connection_id      text        NOT NULL,
  kind               text        NOT NULL,
  args               bytea       NOT NULL,            -- dCBOR of the canonical arguments (1..4096 bytes)
  args_hash          bytea       NOT NULL,            -- SHA-256 of args
  root_principal_id  text        NOT NULL CHECK (root_principal_id LIKE 'usr\_%'),
  cap_s              integer     NOT NULL CHECK (cap_s BETWEEN 30 AND 900),
  min_s              integer     NOT NULL CHECK (min_s >= 1),
  max_s              integer     NOT NULL,
  exp                timestamptz NOT NULL,
  status             text        NOT NULL DEFAULT 'pending'
                                 CHECK (status IN ('pending', 'active', 'degraded', 'failing', 'removed')),
  broker_id          text,                            -- the broker that accepted it
  epoch              bigint      NOT NULL DEFAULT 0,  -- the broker's current epoch for it (WatchBatch.epoch)
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  rate_group         text        NOT NULL DEFAULT '',
  requests_per_poll  integer     NOT NULL DEFAULT 1 CHECK (requests_per_poll >= 1),
  sync               text        NOT NULL DEFAULT 'propose' CHECK (sync IN ('none', 'propose', 'remove')),
  state_reason       text        NOT NULL DEFAULT '',
  expected_latency_s integer     NOT NULL DEFAULT 0 CHECK (expected_latency_s >= 0),
  renewed_at         timestamptz,
  failing_since      timestamptz,
  last_batch_at      timestamptz,
  last_gap_at        timestamptz,
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id),
  CHECK (min_s <= max_s AND max_s <= cap_s)
);
SELECT kelso_workspace_table('sources');
CREATE UNIQUE INDEX sources_key ON sources (workspace_id, connection_id, kind, args_hash, root_principal_id)
  WHERE status <> 'removed';
CREATE INDEX sources_sync ON sources (workspace_id, sync) WHERE sync <> 'none';

--   principal      the owner's principal as it was at the watch's creation, last update or resumption: workspace, leaf,
--                  kind, level, roles, scopes, chain, family, client and app, constraints (core.Principal without the
--                  web session). Policy re-evaluation and intake screening act for it; it holds ids and codes, never a
--                  secret;
--   policy_version the hash of the policy version the watch was last evaluated under (32 bytes);
--   max_latency_s  the latency the owner accepts, looser than the events' caps (23 Admission): the watch's cap is the
--                  looser of the two, so its source polls slower and takes less of the poll budget. 0: the events'
--                  caps.
CREATE TABLE watches (
  workspace_id       text        NOT NULL,
  id                 text        NOT NULL CHECK (id LIKE 'wat\_%'),
  connection_id      text        NOT NULL,
  kind               text        NOT NULL,
  args               jsonb       NOT NULL,                      -- canonical arguments (ids, not content)
  events             text[]      NOT NULL CHECK (cardinality(events) BETWEEN 1 AND 32),
  subscription_id    text,  -- NULL once its subscription was deleted (the watch is paused)
  source_id          text        NOT NULL,
  status             text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused')),
  paused_reason      text        CHECK (paused_reason IN ('user', 'policy', 'revoked', 'connection', 'membership',
                                                        'source_failing', 'consent')),
  cap_s              integer     NOT NULL CHECK (cap_s BETWEEN 30 AND 900),
  owner_principal_id text        NOT NULL,
  chain              text[]      NOT NULL,                      -- the owner's act chain, root first
  root_principal_id  text        NOT NULL,
  client             text        NOT NULL,
  policy_decision    jsonb       NOT NULL DEFAULT '{}'::jsonb,  -- rules and policy version of the last evaluation
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  principal          jsonb       NOT NULL DEFAULT '{}'::jsonb,
  policy_version     bytea,
  max_latency_s      integer     NOT NULL DEFAULT 0 CHECK (max_latency_s = 0 OR max_latency_s BETWEEN 1 AND 900),
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id),
  FOREIGN KEY (workspace_id, source_id) REFERENCES sources (workspace_id, id),
  FOREIGN KEY (workspace_id, subscription_id) REFERENCES subscriptions (workspace_id, id)
    ON DELETE SET NULL (subscription_id),
  CHECK ((status = 'paused') = (paused_reason IS NOT NULL)),
  CHECK (subscription_id IS NOT NULL OR status = 'paused')
);
SELECT kelso_workspace_table('watches');
CREATE INDEX watches_owner ON watches (workspace_id, root_principal_id, client);
CREATE INDEX watches_source ON watches (workspace_id, source_id);
CREATE INDEX watches_active ON watches (workspace_id, status);

-- Accepted batches: the dedupe of re-sent batches (23 Intake). A re-sent (source, epoch, seq) with the same hash is
-- acked again without effect; another hash is watch.batch_mismatch.
CREATE TABLE watch_batches (
  workspace_id text        NOT NULL,
  source_id    text        NOT NULL,
  epoch        bigint      NOT NULL CHECK (epoch >= 0),
  seq          bigint      NOT NULL CHECK (seq >= 0),
  batch_hash   bytea       NOT NULL,  -- watchwire.BatchHash
  items        integer     NOT NULL DEFAULT 0 CHECK (items >= 0),
  gap          boolean     NOT NULL DEFAULT false,
  accepted_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, source_id, epoch, seq),
  FOREIGN KEY (workspace_id, source_id) REFERENCES sources (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('watch_batches');

-- kelso's own recent writes on the items watch kinds address, so a service event on such an item can say which chain of
-- the subscriber's user wrote it (actor.via; 23 Who made a change). Metadata only: the item is named by a digest over
-- its subject fields (the op input fields that address it, gateway/internal/attribution), never by their values, and
-- the chain by its root and top client as subscriptions key their owners. Rows live a day (attribution.Retention) and
-- go with their connection.
CREATE TABLE write_marks (
  workspace_id      text        NOT NULL,
  connection_id     text        NOT NULL,
  subject_key       bytea       NOT NULL,  -- SHA-256 (attribution.Key)
  call_id           text        NOT NULL,
  root_principal_id text        NOT NULL,
  client            text        NOT NULL,
  via_kind          text        NOT NULL CHECK (via_kind IN ('app', 'agent', 'device', 'pat')),
  app_id            text,
  executed_at       timestamptz NOT NULL,
  expires_at        timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, connection_id, subject_key, call_id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('write_marks');
CREATE INDEX write_marks_expiry ON write_marks (workspace_id, expires_at);

-- -------------------------------------------------------------------------------------------------------------------
-- Withheld content (08 Withheld-content release, 10 Markers)
-- -------------------------------------------------------------------------------------------------------------------

-- Each value is sealed under the workspace's data key, bound to what it was withheld from: a call (session and call) or
-- an event delivered to a subscription (subscription and event). A value is released once, through an approval of
-- kelso.content.release@1; a deny deletes it, and the sweep crypto-shreds it at expiry: the ciphertext and the wrapped
-- DEK are emptied, shredded_at is set, and the row stays as a tombstone for a while, so a late release says
-- withheld_expired rather than not_found.
--
-- The owner is a whole call or a whole event; that it is exactly one of them is the gateway's check (content.Put).
-- Deleting a subscription destroys its queued content at once (23 The queue), its withheld values included.
CREATE TABLE withheld_items (
  workspace_id    text        NOT NULL,
  id              text        NOT NULL CHECK (id LIKE 'w\_%'),
  session_id      text,
  call_id         text,
  path            text        NOT NULL,
  reason          text        NOT NULL,
  value_enc       bytea       NOT NULL,
  value_wdek      bytea       NOT NULL,
  value_kref      text        NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  released_at     timestamptz,
  connection_id   text        NOT NULL,
  subscription_id text,
  event_id        text,
  shredded_at     timestamptz,
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, session_id) REFERENCES work_sessions (workspace_id, id),
  CONSTRAINT withheld_items_owner CHECK (
    (session_id IS NULL) = (call_id IS NULL) AND (subscription_id IS NULL) = (event_id IS NULL) AND
    (session_id IS NOT NULL OR subscription_id IS NOT NULL)),
  CONSTRAINT withheld_items_connection
    FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT withheld_items_subscription
    FOREIGN KEY (workspace_id, subscription_id) REFERENCES subscriptions (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('withheld_items');
CREATE INDEX withheld_items_expiry ON withheld_items (workspace_id, expires_at);

-- Which withheld value an approval of kelso.content.release@1 releases, and the work session the value goes to
-- (raised when it is released). Written by the request, read by the approved op, the approver's preview and the
-- deny trigger below. requester is the requester's screening profile (screen.Op) and screen the connection's
-- screening configuration (screen.Connection: data rules and locks, never content) as the request saw them: the
-- released value is screened with them, so the op reads no configuration inside the approval's transaction.
CREATE TABLE content_releases (
  workspace_id text        NOT NULL,
  approval_id  text        NOT NULL,
  withheld_id  text        NOT NULL,
  session_id   text,
  requester    jsonb       NOT NULL,
  screen       jsonb       NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, approval_id),
  FOREIGN KEY (workspace_id, approval_id) REFERENCES approvals (workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY (workspace_id, withheld_id) REFERENCES withheld_items (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('content_releases');
CREATE INDEX content_releases_withheld ON content_releases (workspace_id, withheld_id);

-- The events an agent's child session was handed (kelso_taint_from), recorded when the child is minted: such a
-- session may ask for the values withheld from those events. Kept as long as the session lives.
CREATE TABLE content_session_events (
  workspace_id text        NOT NULL,
  session_id   text        NOT NULL,
  event_id     text        NOT NULL CHECK (event_id LIKE 'evt\_%'),
  expires_at   timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, session_id, event_id),
  FOREIGN KEY (workspace_id, session_id) REFERENCES work_sessions (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('content_session_events');
CREATE INDEX content_session_events_expiry ON content_session_events (workspace_id, expires_at);

-- A deny deletes the value (08 rule 6), in the deny's own transaction: there is no window in which a denied value
-- stays. The request links an approval while holding the approval's row lock and checks its status under it, so a deny
-- either sees the link here or is seen by the request.
-- +goose StatementBegin
CREATE FUNCTION kelso_content_release_denied() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  DELETE FROM withheld_items w USING content_releases r
  WHERE r.workspace_id = NEW.workspace_id AND r.approval_id = NEW.id AND w.workspace_id = r.workspace_id AND w.id = r.withheld_id;
  RETURN NULL;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_content_release_denied() FROM PUBLIC;
CREATE TRIGGER approvals_release_denied AFTER UPDATE OF status ON approvals
  FOR EACH ROW WHEN (NEW.status = 'denied' AND OLD.status IS DISTINCT FROM 'denied')
  EXECUTE FUNCTION kelso_content_release_denied();

-- -------------------------------------------------------------------------------------------------------------------
-- Files (docs/design/25-files.md)
-- -------------------------------------------------------------------------------------------------------------------

-- A file handle is a deferred, re-decided fetch (25 Handles): the gateway keeps the sealed op input, the decision's
-- targets and the metadata step's fingerprint, and nothing of the file. input_sealed is the op input under a data key
-- wrapped with the workspace's file-handle KEK (pkg/keywrap PurposeFileHandle): an envelope the files service writes
-- and reads; this table never sees the plaintext. A handle lives 10 minutes (never past its approval statement's exp),
-- allows one successful transfer and at most 3 attempts; the sweeper deletes it after expires_at.
--
-- One attempt at a time, one success: a claim is the conditional update
--   UPDATE ... SET attempts = attempts + 1, open_attempt = attempts + 1
--   WHERE open_attempt IS NULL AND finished_at IS NULL AND attempts < 3 AND expires_at > now()
-- so a second concurrent fetch finds an attempt open and is refused (conflict); finishing is
--   UPDATE ... SET open_attempt = NULL, outcome = $o, finished_at = (now() when delivered)
--   WHERE open_attempt = $attempt AND finished_at IS NULL
-- so only the open attempt can end, and only once. An attempt that never finishes (a gateway crash) keeps the handle
-- closed until it expires: fail closed. The CHECKs hold this whatever the code does.
CREATE TABLE file_handles (
  workspace_id   text        NOT NULL,
  id             text        NOT NULL CHECK (id LIKE 'fh\_%'),
  call_id        text        NOT NULL,
  chain_hash     bytea       NOT NULL,  -- the creating chain; only a token of the same chain may fetch
  dpop_jkt       text,  -- the creating token's DPoP key, when DPoP-bound
  input_sealed   bytea       NOT NULL,
  targets        jsonb       NOT NULL DEFAULT '{}'::jsonb,
  fingerprint    jsonb       NOT NULL,                                                          -- {size, type, version}
  policy_version integer     NOT NULL,
  approval_id    text,
  expires_at     timestamptz NOT NULL,
  attempts       smallint    NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 3),
  open_attempt   smallint    CHECK (open_attempt BETWEEN 1 AND 3 AND open_attempt = attempts),  -- the attempt in flight
  finished_at    timestamptz,  -- set by the one successful transfer
  outcome        text        CHECK (outcome IN ('delivered', 'refused', 'failed')),  -- the last finished attempt's
  taint_raised   boolean     NOT NULL DEFAULT false,
  created_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  CHECK (finished_at IS NULL OR (outcome = 'delivered' AND open_attempt IS NULL))
);
SELECT kelso_workspace_table('file_handles');
CREATE INDEX file_handles_expiry ON file_handles (workspace_id, expires_at);

-- Staged uploads (25 Uploads; ADR-0048). A stage holds one file a client uploaded before the decision: the approver
-- sees the staged file's facts, and the broker later sends exactly these bytes. Each chunk of at most 256 KiB is sealed
-- (AES-256-GCM) under the stage's own data key, wrapped by the workspace's file KEK (pkg/keywrap PurposeFileHandle),
-- with the workspace, stage, sequence and last flag as associated data: a chunk moved, dropped, reordered or cut fails
-- to open. Postgres never sees a plaintext byte, name or preview.
--
-- A stage is 'staging' while its bytes arrive, 'ready' once complete with its facts, and 'bound' to one call (single
-- use: a conditional update binds it once). It lives 30 minutes unused; the sweeper deletes it after expires_at, and
-- the call's end, a denial or an expired approval delete it at once. Chunks go with their stage.
--
-- facts holds what the decision and the card read: {size, sha256, declared, sniffed, class, findings, scanned}. The
-- name and the safe preview are sealed under the stage's key (name_ct, preview_ct).
CREATE TABLE file_stages (
  workspace_id text        NOT NULL,
  id           text        NOT NULL CHECK (id LIKE 'stg\_%'),
  chain_hash   bytea       NOT NULL,  -- the creating chain; only a token of the same chain may use it
  dpop_jkt     text,                  -- the creating token's DPoP key, when DPoP-bound
  key_kref     text        NOT NULL,  -- the file KEK version that wraps key_wdek (re-wrapped, ADR-0053)
  key_wdek     bytea       NOT NULL,  -- the stage's data key, wrapped
  name_ct      bytea       NOT NULL,  -- sealed under the stage's data key, not a KEK
  preview_ct   bytea,
  status       text        NOT NULL CHECK (status IN ('staging', 'ready', 'bound')),
  size         bigint      NOT NULL DEFAULT 0 CHECK (size >= 0),
  sha256       bytea       CHECK (sha256 IS NULL OR length(sha256) = 32),
  facts        jsonb       NOT NULL DEFAULT '{}'::jsonb,
  call_id      text,                  -- the call it is bound to
  expires_at   timestamptz NOT NULL,
  created_at   timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, id),
  CHECK ((status = 'staging') = (sha256 IS NULL)),
  CHECK ((status = 'bound') = (call_id IS NOT NULL))
);
SELECT kelso_workspace_table('file_stages');
CREATE INDEX file_stages_expiry ON file_stages (workspace_id, expires_at);
CREATE INDEX file_stages_chain ON file_stages (workspace_id, chain_hash);

CREATE TABLE file_stage_chunks (
  workspace_id text    NOT NULL,
  stage_id     text    NOT NULL,
  seq          integer NOT NULL CHECK (seq >= 0),
  ct           bytea   NOT NULL CHECK (length(ct) <= 262144 + 64),
  last         boolean NOT NULL,
  PRIMARY KEY (workspace_id, stage_id, seq),
  FOREIGN KEY (workspace_id, stage_id) REFERENCES file_stages (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('file_stage_chunks');

-- -------------------------------------------------------------------------------------------------------------------
-- Audit (docs/design/12-audit-log.md)
-- -------------------------------------------------------------------------------------------------------------------

-- Entries are inserted in the caller's transaction without seq; the per-workspace sequencer assigns seq and prev_hash.
-- body is the canonical entry (JCS, the bytes the commitment covers) and is authoritative: jsonb neither keeps bytes
-- nor accepts every JSON string (U+0000) or number, so entry is only a derived copy for the filter queries.
--
-- The table is not partitioned: retention pruning clears body, entry and salt in place (the commitment stays), so there
-- is no bulk delete to make cheap (11 Tables).
CREATE TABLE audit_entries (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  id           text        NOT NULL CHECK (id LIKE 'aud\_%'),
  seq          bigint,                -- NULL until sequenced
  kind         text        NOT NULL
                           CHECK (kind IN ('call', 'refusal', 'approval', 'content', 'admin', 'auth', 'config',
                                           'staff', 'system')),
  entry        jsonb,                 -- redacted entry; NULL once pruned or erased
  salt         bytea,                 -- NULL once pruned or erased
  commit_hash  bytea       NOT NULL,  -- SHA-256(salt || JCS(entry))
  leaf_hash    bytea       NOT NULL,  -- SHA-256(0x00 || commit)
  prev_hash    bytea,                 -- chain, set by the sequencer
  created_at   timestamptz NOT NULL DEFAULT now(),
  sequenced_at timestamptz,
  erased_at    timestamptz,
  erased_by    text,
  erase_reason text,
  pruned_at    timestamptz,
  body         bytea,                 -- NULL once pruned or erased
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, seq)
);
SELECT kelso_workspace_table('audit_entries');
CREATE INDEX audit_entries_unsequenced ON audit_entries (workspace_id, created_at) WHERE seq IS NULL;
-- Lookups for approval evidence (12 Verification): the decisions of an approval and the passkey.registered entries of
-- the credentials used.
CREATE INDEX audit_entries_approval ON audit_entries (workspace_id, (entry ->> 'approval')) WHERE kind = 'approval';
CREATE INDEX audit_entries_credential ON audit_entries (workspace_id, (entry ->> 'credential_id')) WHERE kind = 'auth';
-- The audit list's time filters (since, until on GET /v1/audit/entries): sequenced entries of a workspace by the time
-- they were written. A range with fewer entries than a page reads it; a wider one fills its page sooner from
-- (workspace_id, seq).
CREATE INDEX audit_entries_time ON audit_entries (workspace_id, created_at) WHERE seq IS NOT NULL;

-- The transitions an entry may make after its insert: sequencing once (seq, prev_hash, sequenced_at from NULL), and
-- erasure or pruning once (body, entry and salt to NULL together, with erased_at or pruned_at). Everything else is
-- fixed. Column grants already limit the app; this also holds for any other role short of the table owner
-- disabling the trigger.
-- +goose StatementBegin
CREATE FUNCTION kelso_audit_entry_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.workspace_id IS DISTINCT FROM OLD.workspace_id OR NEW.id IS DISTINCT FROM OLD.id
     OR NEW.kind IS DISTINCT FROM OLD.kind OR NEW.commit_hash IS DISTINCT FROM OLD.commit_hash
     OR NEW.leaf_hash IS DISTINCT FROM OLD.leaf_hash OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'audit entry %: identity and commitment are immutable', OLD.id USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.seq IS NOT NULL AND (NEW.seq IS DISTINCT FROM OLD.seq OR NEW.prev_hash IS DISTINCT FROM OLD.prev_hash
     OR NEW.sequenced_at IS DISTINCT FROM OLD.sequenced_at) THEN
    RAISE EXCEPTION 'audit entry %: already sequenced', OLD.id USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.seq IS NULL AND NEW.seq IS NOT NULL AND (NEW.prev_hash IS NULL OR NEW.sequenced_at IS NULL) THEN
    RAISE EXCEPTION 'audit entry %: sequencing sets seq, prev_hash and sequenced_at', OLD.id USING ERRCODE = 'check_violation';
  END IF;
  IF (OLD.erased_at IS NOT NULL AND (NEW.erased_at IS DISTINCT FROM OLD.erased_at OR NEW.erased_by IS DISTINCT FROM OLD.erased_by
      OR NEW.erase_reason IS DISTINCT FROM OLD.erase_reason))
     OR (OLD.pruned_at IS NOT NULL AND NEW.pruned_at IS DISTINCT FROM OLD.pruned_at) THEN
    RAISE EXCEPTION 'audit entry %: erasure and pruning are final', OLD.id USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.body IS DISTINCT FROM OLD.body OR NEW.entry IS DISTINCT FROM OLD.entry OR NEW.salt IS DISTINCT FROM OLD.salt THEN
    IF NEW.body IS NOT NULL OR NEW.entry IS NOT NULL OR NEW.salt IS NOT NULL OR OLD.seq IS NULL
       OR (NEW.erased_at IS NULL AND NEW.pruned_at IS NULL) THEN
      RAISE EXCEPTION 'audit entry %: a body may only be dropped, whole, by erasure or pruning of a sequenced entry', OLD.id
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  IF (NEW.erased_at IS NOT NULL OR NEW.pruned_at IS NOT NULL)
     AND (NEW.body IS NOT NULL OR NEW.entry IS NOT NULL OR NEW.salt IS NOT NULL) THEN
    RAISE EXCEPTION 'audit entry %: an erased or pruned entry has no body', OLD.id USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER audit_entries_guard BEFORE UPDATE ON audit_entries
  FOR EACH ROW EXECUTE FUNCTION kelso_audit_entry_guard();

-- One head row per workspace, updated by the sequencer.
CREATE TABLE audit_heads (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  seq          bigint      NOT NULL DEFAULT 0,
  prev_hash    bytea       NOT NULL,
  tree_size    bigint      NOT NULL DEFAULT 0,
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id),
  CONSTRAINT audit_heads_sizes CHECK (seq >= 0 AND tree_size >= 0)
);
SELECT kelso_workspace_table('audit_heads');

CREATE TABLE audit_checkpoints (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  id           text        NOT NULL CHECK (id LIKE 'ckp\_%'),
  tree_size    bigint      NOT NULL,
  root_hash    bytea       NOT NULL,
  signed_note  text        NOT NULL,  -- C2SP tlog-checkpoint
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, tree_size),
  CONSTRAINT audit_checkpoints_size CHECK (tree_size >= 0)
);
SELECT kelso_workspace_table('audit_checkpoints');

CREATE TABLE audit_cosignatures (
  workspace_id   text        NOT NULL,
  id             text        NOT NULL CHECK (id LIKE 'cos\_%'),
  checkpoint_id  text        NOT NULL,
  witness_key_id text        NOT NULL,
  cosignature    text        NOT NULL,  -- C2SP tlog-cosignature line
  created_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  CONSTRAINT audit_cosignatures_workspace_id_checkpoint_id_witness_key_id_ke
    UNIQUE (workspace_id, checkpoint_id, witness_key_id),
  FOREIGN KEY (workspace_id, checkpoint_id) REFERENCES audit_checkpoints (workspace_id, id)
);
SELECT kelso_workspace_table('audit_cosignatures');

-- The per-workspace Merkle tree of the log (12 Write path). The sequencer stores, in the transaction that assigns seq,
-- the hashes RFC 6962 tree nodes complete when a leaf is appended, at their stored-hash index (the Crosby–Wallach
-- layout of golang.org/x/mod/sumdb/tlog, which C2SP tlog-tiles derive from). Roots and inclusion and consistency proofs
-- are then O(log n) point reads, and tiles can be cut from these rows.
CREATE TABLE audit_tree_hashes (
  workspace_id text   NOT NULL REFERENCES workspaces (workspace_id),
  idx          bigint NOT NULL CHECK (idx >= 0),  -- stored-hash index
  hash         bytea  NOT NULL,                   -- 32 bytes
  PRIMARY KEY (workspace_id, idx)
);
SELECT kelso_workspace_table('audit_tree_hashes');

-- Checkpoints and tree hashes are insert-only: a changed tree_size or note would hide a signed checkpoint without a
-- DELETE.
-- +goose StatementBegin
CREATE FUNCTION kelso_audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END
$$;
-- +goose StatementEnd
CREATE TRIGGER audit_checkpoints_append_only BEFORE UPDATE OR DELETE ON audit_checkpoints
  FOR EACH ROW EXECUTE FUNCTION kelso_audit_append_only();
CREATE TRIGGER audit_tree_hashes_append_only BEFORE UPDATE OR DELETE ON audit_tree_hashes
  FOR EACH ROW EXECUTE FUNCTION kelso_audit_append_only();

-- Audit export role: read-only on audit tables.
GRANT SELECT ON audit_entries, audit_heads, audit_checkpoints, audit_cosignatures, audit_tree_hashes TO kelso_audit_ro;

-- The audit log is append-only for the app: no DELETE anywhere, and on entries UPDATE only of the columns the
-- sequencer, erasure and pruning set (defence in depth under the hash chain).
REVOKE DELETE ON audit_entries, audit_heads, audit_checkpoints, audit_cosignatures, audit_tree_hashes FROM kelso_app;
REVOKE UPDATE ON audit_entries, audit_checkpoints, audit_cosignatures, audit_tree_hashes FROM kelso_app;
GRANT UPDATE (seq, prev_hash, sequenced_at, body, entry, salt, erased_at, erased_by, erase_reason, pruned_at)
  ON audit_entries TO kelso_app;

-- The identity side's audit outbox entries (audit_outbox) already appended to this workspace's log. Delivery inserts
-- the row and appends the entry in one workspace transaction, so an entry delivered twice (a crash before the outbox
-- row was removed, two deliverers at once) is appended once.
CREATE TABLE audit_outbox_delivered (
  workspace_id text        NOT NULL REFERENCES workspaces (workspace_id),
  outbox_id    bigint      NOT NULL,
  delivered_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, outbox_id)
);
SELECT kelso_workspace_table('audit_outbox_delivered');

-- -------------------------------------------------------------------------------------------------------------------
-- Keys (11 Key hierarchy)
-- -------------------------------------------------------------------------------------------------------------------

-- The lifecycle of each key version. A 'next' version exists in the backend and is published (JWKS, broker keysets, the
-- audit log's dual-signed checkpoint) but doesn't sign or wrap by default until it is activated, for rotations that
-- must be announced before use (11 Rotation, 06 Gateway keys). event-queue wraps subscription data keys, event-cursor
-- MACs cursors, file-handle wraps the data keys of file handles and stages.
CREATE TABLE workspace_keys (
  workspace_id        text        NOT NULL REFERENCES workspaces (workspace_id),
  id                  text        NOT NULL CHECK (id LIKE 'key\_%'),
  purpose             text        NOT NULL CHECK (purpose IN ('data', 'token-sign', 'grant-sign', 'log-sign', 'mac',
                                    'event-queue', 'event-cursor', 'file-handle')),
  key_ref             text        NOT NULL,  -- backend, key id, version
  version             integer     NOT NULL,
  status              text        NOT NULL DEFAULT 'active'
                                  CHECK (status IN ('next', 'active', 'retiring', 'disabled', 'destroyed')),
  wrapped_private_key bytea,                 -- only when the backend can't hold the key itself
  public_key          bytea,
  created_at          timestamptz NOT NULL DEFAULT now(),
  not_before          timestamptz NOT NULL DEFAULT now(),
  retire_after        timestamptz,
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, purpose, version)
);
SELECT kelso_workspace_table('workspace_keys');
-- At most one active and one staged version per workspace and purpose. Rotation demotes the old version to 'retiring'
-- and activates the new one in the same transaction; the index makes a lost race fail instead of leaving two active
-- keys.
CREATE UNIQUE INDEX workspace_keys_one_active ON workspace_keys (workspace_id, purpose) WHERE status = 'active';
CREATE UNIQUE INDEX workspace_keys_one_next ON workspace_keys (workspace_id, purpose) WHERE status = 'next';

-- Workspace keys wrapped by the deployment's root key (ADR-0046): one row per workspace, purpose and version holds the
-- key's secret wrapped by the root key (keywrap/envelope), with the workspace, purpose, key id, version and algorithm
-- bound as associated data. The root key itself stays in its backend (the keyring file, a cloud KMS, Vault transit);
-- this table alone opens nothing.
--
-- Crypto-shredding sets state 'destroyed' and deletes the wrapped secret (wrapped IS NULL exactly then). No foreign
-- key to workspaces: the first keys are made while the workspace's own row is still in its bootstrap transaction.
CREATE TABLE workspace_key_material (
  workspace_id text        NOT NULL,
  purpose      text        NOT NULL CHECK (length(purpose) BETWEEN 1 AND 32),
  version      integer     NOT NULL CHECK (version > 0),
  key_id       text        NOT NULL CHECK (length(key_id) BETWEEN 1 AND 64),
  alg          text        NOT NULL CHECK (alg IN ('A256GCM', 'Ed25519', 'HS256')),
  wrapped      bytea,
  root_ref     text        NOT NULL CHECK (length(root_ref) BETWEEN 1 AND 1024),  -- JSON: backend, key id, version
  state        text        NOT NULL CHECK (state IN ('active', 'disabled', 'destroyed')),
  created_at   timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, purpose, version),
  CHECK ((state = 'destroyed') = (wrapped IS NULL))
);
SELECT kelso_workspace_table('workspace_key_material');

-- Which root key versions wrap the stored workspace keys, across every workspace (ADR-0046 Rotation). keys rotate-root
-- must rewrap every workspace that has keys, not only the one the host's config names, and keys prune-root may retire
-- a root version only when no workspace's key is wrapped under it. Both need to see every workspace, which kelso_app
-- never does: workspace_key_material is under the one forced workspace_isolation policy like every table.
--
-- kelso_root_key_usage() is the one way across. It runs as the table's owner, and returns only counts by workspace and
-- root reference: never a wrapped key, a key id or a purpose. The owner is subject to row-level security too (FORCE),
-- so the function lifts FORCE for its own transaction and sets it again before it returns. ALTER TABLE takes an
-- ACCESS EXCLUSIVE lock until that transaction ends, so no other session ever sees the table without FORCE, and an
-- error rolls the change back with the rest. Its callers run it alone in a short transaction (Store.RootKeyUsage),
-- with the gateway stopped: in a running gateway the lock would briefly hold up key reads. The table is named with
-- its schema and the search path is pinned, so no object a caller makes (a temporary table) stands in for it.
-- +goose StatementBegin
DO $$
BEGIN
  EXECUTE format($fn$
    CREATE FUNCTION kelso_root_key_usage() RETURNS TABLE (workspace_id text, root_ref text, wrapped_keys bigint)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
    BEGIN
      ALTER TABLE %1$I.workspace_key_material NO FORCE ROW LEVEL SECURITY;
      RETURN QUERY SELECT m.workspace_id, m.root_ref, count(*) FROM %1$I.workspace_key_material m
        WHERE m.wrapped IS NOT NULL GROUP BY m.workspace_id, m.root_ref ORDER BY m.workspace_id, m.root_ref;
      ALTER TABLE %1$I.workspace_key_material FORCE ROW LEVEL SECURITY;
    END
    $body$ $fn$, current_schema());
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_root_key_usage() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_root_key_usage() TO kelso_app;

-- Re-wrap jobs for the workspace keys that wrap stored data keys (ADR-0053; gateway/internal/keys/rewrap). After keys
-- rotate-workspace makes a new version of a KEK purpose (data, event-queue, file-handle) active, a job moves every
-- stored data key still wrapped under an older version onto it, without touching the data key or its ciphertext, and
-- then retires the older versions. One row per workspace, purpose and target version.
--
-- Progress (source, after_key and the counters) is written in the transaction that moves each batch of rows, so a
-- crash loses at most the batch in flight, which the next run repeats: every move is a compare-and-set on the row's
-- wrapped key and key reference. A runner holds the job's row (FOR UPDATE SKIP LOCKED) for the length of one batch,
-- so gateway instances sharing the database take turns and never move a row twice.
CREATE TABLE key_rewrap_jobs (
  workspace_id     text        NOT NULL,
  purpose          text        NOT NULL CHECK (purpose IN ('data', 'event-queue', 'file-handle')),
  to_version       integer     NOT NULL CHECK (to_version > 0),
  state            text        NOT NULL DEFAULT 'rewrapping'
                     CHECK (state IN ('rewrapping', 'rewrapped', 'retired', 'superseded', 'stuck')),
  source           text        NOT NULL DEFAULT '' CHECK (length(source) <= 64),      -- the source being scanned
  after_key        text        NOT NULL DEFAULT '' CHECK (length(after_key) <= 256),  -- the last row scanned in it
  pass             integer     NOT NULL DEFAULT 1 CHECK (pass > 0),
  moved            bigint      NOT NULL DEFAULT 0 CHECK (moved >= 0),                 -- rows moved, every pass
  pass_moved       bigint      NOT NULL DEFAULT 0 CHECK (pass_moved >= 0),            -- rows moved in this pass
  failed           bigint      NOT NULL DEFAULT 0 CHECK (failed >= 0),  -- rows that didn't open in this pass
  remaining        bigint      CHECK (remaining >= 0),  -- rows under older versions at the last count; NULL before it
  last_error       text        NOT NULL DEFAULT '' CHECK (length(last_error) <= 300),
  retired_versions integer[]   NOT NULL DEFAULT '{}',
  runner           text        NOT NULL DEFAULT ''
                               CHECK (length(runner) <= 128),  -- the instance that last worked on it
  created_at       timestamptz NOT NULL,
  updated_at       timestamptz NOT NULL,
  rewrapped_at     timestamptz,  -- the last pass found nothing left
  retire_after     timestamptz,  -- rewrapped_at plus the grace for writes in flight
  retired_at       timestamptz,
  PRIMARY KEY (workspace_id, purpose, to_version),
  CHECK ((state = 'retired') = (retired_at IS NOT NULL))
);
SELECT kelso_workspace_table('key_rewrap_jobs');

-- -------------------------------------------------------------------------------------------------------------------
-- Operations
-- -------------------------------------------------------------------------------------------------------------------

-- Idempotency-Key on op calls (13 Conventions). principal_id holds the caller's scope (idempotency.Scope: root, app,
-- client and leaf). A row keeps what a retry gets back: the status, the call or approval id, and response, the
-- outcome's metadata (the decision, or the problem's code and rule), never the op's output or a problem's detail. A row
-- whose response_status is NULL is a request in flight. expires_at counts from when the outcome is final; while it is
-- NULL (the request runs, its approval is open, or the gateway stopped and the sweep hasn't settled the key) the key
-- never expires.
CREATE TABLE idempotency_keys (
  workspace_id    text        NOT NULL REFERENCES workspaces (workspace_id),
  principal_id    text        NOT NULL,
  key             text        NOT NULL,
  request_hash    bytea       NOT NULL,
  response_status integer,
  response_hash   bytea,
  response_ref    text,  -- call or approval id the first request produced
  expires_at      timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now(),
  response        jsonb,
  PRIMARY KEY (workspace_id, principal_id, key)
);
SELECT kelso_workspace_table('idempotency_keys');
-- The periodic sweep deletes expired keys of every scope.
CREATE INDEX idempotency_keys_expires ON idempotency_keys (workspace_id, expires_at);

-- The live gateway instances (25 Receipt v3, rolling upgrades). A gateway honours a broker's Hello.file_protocol only
-- while every live instance of the deployment speaks it: an older instance could still run reconcile or read a broker's
-- receipt export, and it stops at the first receipt v3. Each instance records itself here at start and on a heartbeat;
-- download ops stay hidden (broker_upgrade_needed) while any instance seen within the liveness window reports a lower
-- file_protocol. An instance that never writes this table isn't seen here, so the rule needs the operator's rolling
-- order too (brokers first, then gateways), and an instance whose row is missing or stale counts as older: downloads
-- fail closed.
CREATE TABLE gateway_instances (
  workspace_id  text        NOT NULL,
  instance      text        NOT NULL CHECK (length(instance) BETWEEN 1 AND 128),
  release       text        NOT NULL CHECK (length(release) <= 128),
  file_protocol integer     NOT NULL CHECK (file_protocol >= 0),
  started_at    timestamptz NOT NULL,
  seen_at       timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, instance)
);
SELECT kelso_workspace_table('gateway_instances');
CREATE INDEX gateway_instances_seen ON gateway_instances (workspace_id, seen_at);

-- -------------------------------------------------------------------------------------------------------------------
-- The identity schema (29 The identity schema, ADR-0041 §2)
-- -------------------------------------------------------------------------------------------------------------------

-- Accounts are global to the instance, so they can't live under the workspace policy. They live in their own schema,
-- reached only by their own role through Store.WithIdentity:
--
--   * the schema is named after the workspace schema, "<schema>_identity" ("public_identity" on a default install),
--     so that every test schema gets its own;
--   * the install's identity role, named like the schema ("<schema>_identity"), has the DML it needs here and nothing
--     in the workspace schema, and no other install's role has anything here: several installs on one database are
--     kept apart by access, not only by name. kelso_app has nothing here. The installer creates the role and gives it
--     (or a member of it) a login (KELSO_IDENTITY_DATABASE_URL); this migration refuses to run without it;
--   * no table here has row-level security: the protection is the grants and the one code path, and the tests
--     reflect over them (no workspace role reaches this schema, the identity role reaches no workspace table);
--   * nothing here holds workspace data: an account has no roles, connections, policy or audit content. A membership
--     row is an index for sign-in and the switcher; the workspace's users row is authoritative, and a request is
--     admitted only when both sides agree (store.CheckMembership).
--
-- The tables are created with the search path set to the identity schema, so their names are unqualified (sqlc reads
-- these statements for gateway/internal/store/identitydb); the last block sets the search path back.

-- +goose StatementBegin
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = current_schema() || '_identity') THEN
    RAISE EXCEPTION 'the role % is missing; the installer creates it (deploy/FRESH-INSTALL.md)',
      current_schema() || '_identity';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = current_schema() || '_identity' AND (rolsuper OR rolbypassrls)) THEN
    RAISE EXCEPTION 'the role % is a superuser or bypasses row-level security', current_schema() || '_identity';
  END IF;
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  EXECUTE format('CREATE SCHEMA %I', current_schema() || '_identity');
  EXECUTE format('REVOKE ALL ON SCHEMA %I FROM PUBLIC', current_schema() || '_identity');
  EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', current_schema() || '_identity', current_schema() || '_identity');
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd

-- The one instance record (29 Self-hosted and cloud), written by `kelso-gateway init`: the WebAuthn RP ID and origin
-- every account passkey is bound to, and the operator workspace, whose owners change instance settings. One row: id is
-- always 1.
CREATE TABLE instance (
  id                 smallint    NOT NULL DEFAULT 1 CHECK (id = 1),
  rp_id              text        NOT NULL,
  origin             text        NOT NULL,
  operator_workspace text        NOT NULL CHECK (operator_workspace LIKE 'wsp\_%'),
  created_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id)
);

-- One person on the instance (acc_…).
CREATE TABLE accounts (
  id           text        NOT NULL CHECK (id LIKE 'acc\_%'),
  display_name text        NOT NULL DEFAULT '',
  status       text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'deleted')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_sign_in timestamptz,
  PRIMARY KEY (id)
);

-- Addresses, normalised (lowercase domain), verified by a code from the instance's mailer or, for a domain a workspace
-- verified, by that workspace's provider (verified_by "idp:<wsp>/<idp>"). Only verified addresses ever suggest a link,
-- and never make one.
CREATE TABLE account_emails (
  account_id  text        NOT NULL REFERENCES accounts (id),
  address     text        NOT NULL,
  verified_at timestamptz,
  verified_by text        CHECK (verified_by = 'code' OR verified_by LIKE 'idp:wsp\_%'),
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, address),
  CHECK ((verified_at IS NULL) = (verified_by IS NULL))
);
CREATE INDEX account_emails_address ON account_emails (address);

-- The account's passkeys, credential ids unique per instance (one credential belongs to exactly one account).
-- backup_eligible and backup_state are the WebAuthn L3 backup flags as registered: an assertion whose backup
-- eligibility differs is refused, and the backup state is kept current for display. provenance (29 Passkey
-- provenance): 'account' admits to every workspace of the account that accepts passkeys; 'idp' (with idp_workspace)
-- was registered from a session whose only proof was that workspace's provider and admits to that workspace only.
CREATE TABLE account_passkeys (
  id              text        NOT NULL CHECK (id LIKE 'pk\_%'),
  account_id      text        NOT NULL REFERENCES accounts (id),
  credential_id   bytea       NOT NULL,
  public_key      bytea       NOT NULL,  -- COSE_Key
  alg             integer     NOT NULL,  -- COSE algorithm: -7 (ES256) or -8/-19 (Ed25519)
  sign_count      bigint      NOT NULL DEFAULT 0,
  transports      text[]      NOT NULL DEFAULT '{}',
  aaguid          bytea,
  backup_eligible boolean     NOT NULL DEFAULT false,
  backup_state    boolean     NOT NULL DEFAULT false,
  name            text        NOT NULL DEFAULT '',
  provenance      text        NOT NULL CHECK (provenance IN ('account', 'idp')),
  idp_workspace   text        CHECK (idp_workspace LIKE 'wsp\_%'),
  created_at      timestamptz NOT NULL DEFAULT now(),
  last_used_at    timestamptz,
  removed_at      timestamptz,
  PRIMARY KEY (id),
  UNIQUE (credential_id),
  CHECK ((provenance = 'idp') = (idp_workspace IS NOT NULL))
);
CREATE INDEX account_passkeys_account ON account_passkeys (account_id) WHERE removed_at IS NULL;

-- Web sessions, one per account and browser (22 Authentication to the API): the cookie's hash, the page's DPoP key
-- (every call of a bound session carries a proof made with it), idle and absolute expiry.
CREATE TABLE account_sessions (
  id                  text        NOT NULL CHECK (id LIKE 'wss\_%'),
  id_hash             bytea       NOT NULL,  -- SHA-256 of the cookie value
  account_id          text        NOT NULL REFERENCES accounts (id),
  passkey_id          text        REFERENCES account_passkeys (id),
  dpop_jkt            text,
  created_at          timestamptz NOT NULL DEFAULT now(),
  last_seen_at        timestamptz NOT NULL DEFAULT now(),
  idle_expires_at     timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  revoked_at          timestamptz,
  PRIMARY KEY (id),
  UNIQUE (id_hash)
);
CREATE INDEX account_sessions_account ON account_sessions (account_id) WHERE revoked_at IS NULL;

-- The workspaces a session was admitted to (29 Web sessions and the switcher). While an instance serves one workspace a
-- session holds one grant; method is how it was admitted (passkey, or idp with idp_id).
CREATE TABLE session_grants (
  session_id   text        NOT NULL REFERENCES account_sessions (id),
  workspace_id text        NOT NULL CHECK (workspace_id LIKE 'wsp\_%'),
  method       text        NOT NULL CHECK (method IN ('passkey', 'idp')),
  idp_id       text        CHECK (idp_id LIKE 'idp\_%'),
  granted_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  ended_at     timestamptz,
  ended_reason text,
  PRIMARY KEY (session_id, workspace_id),
  CHECK ((method = 'idp') = (idp_id IS NOT NULL)),
  CHECK ((ended_at IS NULL) = (ended_reason IS NULL))
);
CREATE INDEX session_grants_workspace ON session_grants (workspace_id) WHERE ended_at IS NULL;

-- The index of an account's memberships, for sign-in and the switcher. The workspace's users row (with account_id) is
-- authoritative for status and roles; a request is admitted only when this row is active and names the same usr_ as an
-- active users row with this account (store.CheckMembership). Written after the workspace side.
CREATE TABLE memberships (
  account_id   text        NOT NULL REFERENCES accounts (id),
  workspace_id text        NOT NULL CHECK (workspace_id LIKE 'wsp\_%'),
  user_id      text        NOT NULL CHECK (user_id LIKE 'usr\_%'),
  status       text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'ended')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  ended_at     timestamptz,
  PRIMARY KEY (account_id, workspace_id, user_id),
  UNIQUE (workspace_id, user_id),
  CHECK ((status = 'ended') = (ended_at IS NOT NULL))
);
CREATE UNIQUE INDEX memberships_active ON memberships (account_id, workspace_id) WHERE status = 'active';

-- The workspace of an opaque credential, by its public id (29 How a request names its workspace): looked up first, then
-- the secret is checked inside that workspace only. Never a secret or its hash. Written in the same request as the
-- credential, after the workspace side (a failed locator write fails the issue).
CREATE TABLE credential_locators (
  kind         text        NOT NULL CHECK (kind IN ('refresh_token', 'pat', 'device_code', 'user_code',
                             'authorization_code', 'join_token', 'invite', 'enrol_code', 'app_client', 'oauth_flow')),
  public_id    text        NOT NULL CHECK (length(public_id) BETWEEN 1 AND 200),
  workspace_id text        NOT NULL CHECK (workspace_id LIKE 'wsp\_%'),
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz,
  PRIMARY KEY (kind, public_id)
);
CREATE INDEX credential_locators_expiry ON credential_locators (expires_at) WHERE expires_at IS NOT NULL;

-- Sign-in and registration challenges that run before a workspace is known (discoverable sign-in, account passkey
-- registration). Single use. A registration that creates an account by invite (29 Invitations) names the invite it was
-- begun with and the id the new account gets (the WebAuthn user handle of the registration) with its display name; the
-- account exists only once the invite is accepted, so it can't be account_id (a reference to accounts).
CREATE TABLE webauthn_ceremonies (
  id               text        NOT NULL CHECK (id LIKE 'wch\_%'),
  kind             text        NOT NULL CHECK (kind IN ('sign_in', 'register')),
  challenge        bytea       NOT NULL,
  account_id       text        REFERENCES accounts (id),
  session_id       text,
  enrol_code_id    text,
  expires_at       timestamptz NOT NULL,
  used_at          timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  invite_id        text        CHECK (invite_id LIKE 'inv\_%'),
  new_account_id   text        CHECK (new_account_id LIKE 'acc\_%'),
  new_account_name text,
  PRIMARY KEY (id),
  CONSTRAINT webauthn_ceremonies_invite
    CHECK ((invite_id IS NULL) = (new_account_id IS NULL) AND (invite_id IS NULL) = (new_account_name IS NULL)
           AND (invite_id IS NULL OR (account_id IS NULL AND kind = 'register')))
);
CREATE INDEX webauthn_ceremonies_expiry ON webauthn_ceremonies (expires_at);

-- The audit outbox. A change on the identity side (a passkey registered, a recovery, a sign-in, a passkey removed) is
-- audited in the logs of the workspaces it reaches, which live in another schema behind another login, so no
-- transaction spans both. The change writes its entries here in its own transaction; they are appended to each
-- workspace's log after the commit, and again until that succeeds (authn's outbox delivery; idempotent through the
-- workspace's audit_outbox_delivered). A change that rolls back leaves no entry; one that commits reaches every log it
-- names.
CREATE TABLE audit_outbox (
  id           bigint      GENERATED ALWAYS AS IDENTITY,
  workspace_id text        NOT NULL CHECK (workspace_id LIKE 'wsp\_%'),
  entry        jsonb       NOT NULL,  -- core.AuditEntry: kind, event, time and fields
  created_at   timestamptz NOT NULL DEFAULT now(),
  attempts     integer     NOT NULL DEFAULT 0,
  last_error   text,
  -- The passkey a passkey.registered entry introduces: it doesn't reach workspace_id while the entry waits here, so
  -- nothing it decides can come before its registration in that log (tlog.VerifyApprovalBundle).
  passkey_id   text,
  PRIMARY KEY (id)
);
CREATE INDEX audit_outbox_passkey ON audit_outbox (passkey_id, workspace_id) WHERE passkey_id IS NOT NULL;

-- Grants: the install's identity role reads and writes these tables and nothing else; no other role gets anything. The
-- search path goes back to the workspace schema for the migrations after this one.
-- +goose StatementBegin
DO $$
DECLARE
  sch text := current_setting('kelso.migrate_main_schema') || '_identity';
BEGIN
  EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM PUBLIC', sch);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %I TO %I', sch, sch);
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
