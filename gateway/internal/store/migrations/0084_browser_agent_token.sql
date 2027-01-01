-- +goose Up
-- The token with which an agent connects to its browser (docs/design/38-browser-host.md, Session tokens).
--
--   agent_token   its SHA-256. A new token takes its place;
--   agent_number  the number of the profile's wanted state that it was made for. At any other number it opens nothing.
ALTER TABLE browser_sessions
  ADD COLUMN agent_token  bytea CHECK (octet_length(agent_token) = 32),
  ADD COLUMN agent_number bigint,
  ADD CHECK ((agent_token IS NULL) = (agent_number IS NULL));
