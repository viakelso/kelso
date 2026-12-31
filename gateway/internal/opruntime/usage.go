package opruntime

import (
	"context"
	"log/slog"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// MCPUsage counts a call to an MCP server with a daily limit (09 A daily limit).
type MCPUsage interface {
	Count(ctx context.Context, u store.MCPUsageAddParams) error
}

// usageDays is how many days a connection's counts are kept.
const usageDays = 35

// count notes that a call of a tool went out, if its server has a daily limit. It is an estimate for people to look at, so
// a count that can't be written stops nothing.
func (c *runCtx) count(a *brokerv1.McpCall) {
	s, ok := c.m.MCPServerNamed(a.GetServer())
	if !ok || s.Daily == nil || a.GetTool() == manifest.ToolsList || c.rt.cfg.Usage == nil {
		return
	}
	d, now := c.call.Descriptor, c.rt.cfg.Clock.Now()
	day, _ := s.Daily.Day(now)
	ctx, cancel := audit.Outlive(c)
	defer cancel()
	if err := c.rt.cfg.Usage.Count(ctx, store.MCPUsageAddParams{WorkspaceID: string(d.Workspace), ConnectionID: string(d.Connection.ID),
		Server: s.ID, Day: day, KeepFrom: now.AddDate(0, 0, -usageDays).Format(time.DateOnly), Consumer: d.Principal.Consumer(),
		Weight: int64(s.Daily.Weight(a.GetTool()))}); err != nil {
		slog.WarnContext(ctx, "a call to an MCP server wasn't counted", "connection", string(d.Connection.ID), "code", string(kelso.CodeOf(err)))
	}
}

// StoreUsage is the MCPUsage of the gateway: the mcp_usage table.
type StoreUsage struct {
	Tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error
}

// Count implements MCPUsage.
func (s StoreUsage) Count(ctx context.Context, u store.MCPUsageAddParams) error {
	return s.Tx(ctx, core.WorkspaceID(u.WorkspaceID), func(q *store.Queries) error { return q.MCPUsageAdd(ctx, u) })
}
