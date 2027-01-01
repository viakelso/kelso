-- +goose Up
-- mcp_usage counts the calls kelso sent to a service's MCP server that has a daily limit (09 A daily limit), for the
-- connection's health view. It is an estimate: a count that is lost with a crash is not made up for.
--
--   server     the server's id in the connector's manifest, '' for the only one without an id
--   day        the date (2027-02-01) by the clock the service's limit follows
--   consumer   for whom the calls were (40 The consumer), '' when the gateway doesn't know
--   used       the calls, each with the weight the service gives it
CREATE TABLE mcp_usage (
  workspace_id  text   NOT NULL,
  connection_id text   NOT NULL,
  server        text   NOT NULL,
  day           text   NOT NULL,
  consumer      text   NOT NULL,
  used          bigint NOT NULL,
  PRIMARY KEY (workspace_id, connection_id, server, day, consumer),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id) ON DELETE CASCADE
);
SELECT kelso_workspace_table('mcp_usage');

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
