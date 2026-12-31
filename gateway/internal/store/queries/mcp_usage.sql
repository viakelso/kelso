-- Calls to MCP servers with a daily limit (09 A daily limit). Every query runs inside store.WithWorkspace and also filters by
-- @workspace_id.

-- name: MCPUsageAdd :exec
-- One call of a tool that counts @weight times. The first of a day removes the connection's days before @keep_from.
WITH added AS (
  INSERT INTO mcp_usage (workspace_id, connection_id, server, day, consumer, used)
  VALUES (@workspace_id, @connection_id, @server, @day, @consumer, @weight::bigint)
  ON CONFLICT (workspace_id, connection_id, server, day, consumer) DO UPDATE SET used = mcp_usage.used + excluded.used
  RETURNING (xmax = 0) AS first
)
DELETE FROM mcp_usage m WHERE m.workspace_id = @workspace_id AND m.connection_id = @connection_id AND m.day < @keep_from
  AND EXISTS (SELECT 1 FROM added WHERE first);

-- name: MCPUsageSince :many
-- Every connection's counts from the day @since on, with the connector: a limit may be one for several connections.
SELECT u.connection_id, c.connector, u.server, u.day, u.consumer, u.used FROM mcp_usage u
JOIN connections c ON c.workspace_id = u.workspace_id AND c.id = u.connection_id
WHERE u.workspace_id = @workspace_id AND u.day >= @since
ORDER BY u.used DESC, u.consumer;
