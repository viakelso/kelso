-- +goose Up
-- The statement that no AI agent or model is behind a program (05 The use of a caller). NULL: not stated, so what the program
-- does counts as an agent's.
--   oauth_clients.without_agent_at, without_agent_by   when an admin stated it for an app, and who; never beside an automation
--                                                      other than interactive, whichever version of the gateway writes;
--   devices.without_agent_at                           when the person who signed a CLI in stated it for this sign-in.
ALTER TABLE oauth_clients
  ADD COLUMN without_agent_at timestamptz,
  ADD COLUMN without_agent_by text,
  ADD CONSTRAINT oauth_clients_without_agent CHECK ((without_agent_at IS NULL) = (without_agent_by IS NULL)),
  ADD CONSTRAINT oauth_clients_without_agent_automation
    CHECK (without_agent_at IS NULL OR coalesce(automation = 'interactive', false));
ALTER TABLE devices ADD COLUMN without_agent_at timestamptz;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
