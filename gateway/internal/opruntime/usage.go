package opruntime

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// MCPUsage counts the calls to MCP servers with a daily limit (09 A daily limit). Count never waits.
type MCPUsage interface {
	Count(u store.MCPUsageAddParams)
}

// count notes that a call of a tool went out times times, the last time after at, if its server has a daily limit.
func (c *runCtx) count(a *brokerv1.McpCall, at time.Time, times int64) {
	c.rt.count(c.call.Descriptor.Principal, c.conn.Ref.ID, c.m, a, at, times)
}

func (r *Runtime) count(p core.Principal, con core.ConnectionID, m *manifest.Manifest, a *brokerv1.McpCall, at time.Time, times int64) {
	s, ok := m.MCPServerNamed(a.GetServer())
	if !ok || s.Daily == nil || a.GetTool() == manifest.ToolsList || r.cfg.Usage == nil || times == 0 {
		return
	}
	day, _ := s.Daily.Day(at)
	r.cfg.Usage.Count(store.MCPUsageAddParams{WorkspaceID: string(p.Workspace), ConnectionID: string(con),
		Server: s.ID, Day: day, Consumer: p.Consumer(), Weight: times * int64(s.Daily.Weight(a.GetTool()))})
}

// timesSent is how often the tool's own request went out by the broker's answer. A broker that doesn't say sent it once
// unless it refused.
func timesSent(r *brokerv1.ExecResult) int64 {
	switch {
	case r != nil && r.CallsSent != nil:
		return int64(min(r.GetCallsSent(), 2)) // it is never sent more often
	case r.GetStatus() == brokerv1.ExecResult_REFUSED:
		return 0
	}
	return 1
}

const (
	usageWaiting = 1000            // counts that wait to be written; more are dropped
	usageWrite   = 2 * time.Second // the longest one write may take, a wait for another gateway's lock included
)

// UsageLog is the MCPUsage of the gateway: Run writes the counts to the mcp_usage table, one after the other. A count that
// can't be written, or for which there is no place, is dropped and logged: it is an estimate for people to look at.
type UsageLog struct {
	tx      func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error
	log     *slog.Logger
	waiting chan store.MCPUsageAddParams
	dropped atomic.Int64
}

// NewUsageLog returns a UsageLog that writes with tx (store.WithWorkspace).
func NewUsageLog(tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error, log *slog.Logger) *UsageLog {
	return &UsageLog{tx: tx, log: log, waiting: make(chan store.MCPUsageAddParams, usageWaiting)}
}

// Count implements MCPUsage.
func (l *UsageLog) Count(u store.MCPUsageAddParams) {
	select {
	case l.waiting <- u:
	default:
		l.dropped.Add(1) // Run logs it: a line for each would be a flood
	}
}

// Run writes what Count was given until ctx ends, and then what still waits, for no longer than one write may take.
func (l *UsageLog) Run(ctx context.Context) {
	for {
		select {
		case u := <-l.waiting:
			l.write(ctx, u)
		case <-ctx.Done():
			end, cancel := context.WithTimeout(context.WithoutCancel(ctx), usageWrite)
			defer cancel()
			for end.Err() == nil {
				select {
				case u := <-l.waiting:
					l.write(end, u)
				default:
					return
				}
			}
			return
		}
	}
}

func (l *UsageLog) write(ctx context.Context, u store.MCPUsageAddParams) {
	// A write that has begun isn't cut off by the gateway's end.
	out, cancel := context.WithTimeout(context.WithoutCancel(ctx), usageWrite)
	defer cancel()
	if err := l.tx(out, core.WorkspaceID(u.WorkspaceID), func(q *store.Queries) error { return q.MCPUsageAdd(out, u) }); err != nil {
		l.log.Warn("a call to an MCP server wasn't counted", "connection", u.ConnectionID, "err", err.Error())
	}
	if n := l.dropped.Swap(0); n > 0 {
		l.log.Warn("calls to MCP servers weren't counted: too many counts wait to be written", "calls", n)
	}
}
