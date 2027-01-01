-- Calls to MCP servers with a daily limit (09 A daily limit). Every query runs inside store.WithWorkspace and also filters by
-- @workspace_id.

-- name: MCPUsageAdd :exec
-- Calls of tools that count @weight times together.
INSERT INTO mcp_usage (workspace_id, connection_id, server, day, consumer, used)
VALUES (@workspace_id, @connection_id, @server, @day, @consumer, @weight::bigint)
ON CONFLICT (workspace_id, connection_id, server, day, consumer) DO UPDATE SET used = mcp_usage.used + excluded.used;

-- name: MCPUsagePrune :exec
-- The days before @keep_from of every connection, a removed one too.
DELETE FROM mcp_usage WHERE workspace_id = @workspace_id AND day < @keep_from;

-- name: MCPUsageSince :many
-- Every connection's counts from the day @since on, with the connector: a limit may be one for several connections.
SELECT u.connection_id, c.connector, u.server, u.day, u.consumer, u.used FROM mcp_usage u
JOIN connections c ON c.workspace_id = u.workspace_id AND c.id = u.connection_id
WHERE u.workspace_id = @workspace_id AND u.day >= @since
ORDER BY u.used DESC, u.consumer;
