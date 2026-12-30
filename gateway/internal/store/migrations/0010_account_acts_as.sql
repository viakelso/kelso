-- +goose Up
-- connections.account_acts_as: the id the service's own answers use for the pinned account, where the connector's manifest
-- says it is another than account_id (account.acts_as), as the broker reported it. The op code gets it, and an event's
-- author is compared with it. NULL: account_id. Like account_kind it describes the pinned account only and is dropped
-- when account_id changes.
ALTER TABLE connections ADD COLUMN account_acts_as text;
-- connections.acts_as_run, acts_as_revision: the run of the broker account_acts_as came from and the revision of the
-- credential it belongs to, compared as scopes_run and scopes_revision are (0004). They stay when account_id changes, so
-- that a late answer about an earlier credential stays late.
ALTER TABLE connections ADD COLUMN acts_as_run bigint NOT NULL DEFAULT 0;
ALTER TABLE connections ADD COLUMN acts_as_revision bigint NOT NULL DEFAULT 0;
