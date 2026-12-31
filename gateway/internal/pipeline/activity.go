package pipeline

import (
	"context"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// Connection activity (22 Screens: Connections, Health): the call's outcome as the connection's health view shows
// it, written in the transaction that appends the call's audit entry, so the view never shows an outcome the log
// lacks. It holds codes, the error's safe detail (never values), the op name and the call id.

// Caps of the activity row's text columns.
const (
	maxActivityDetail = 200
	maxActivityCode   = 64
	maxActivityOp     = 160
)

// preSendActivity are the refusals before any request that the health view shows: each has a fix the owner can
// act on (a policy rule; a floor or taint refusal explains why the rule can't help). The rest (invalid input, a
// target that doesn't resolve, an approval that is pending) say nothing about the connection.
var preSendActivity = map[problem.Code]bool{
	problem.PolicyDenied: true, problem.FloorDenied: true, problem.TaintDenied: true, problem.RateLimited: true,
}

// BenignActivity are the failures that say nothing about the connection: the caller's input, an item that doesn't
// exist, a filter that withheld content. The health view shows one as the last error but raises no issue (admin's
// benignErrors is the same set), so StoreActivity writes them at most once a minute (activityBenignEvery).
var BenignActivity = map[problem.Code]bool{
	problem.InvalidInput: true, problem.NotFound: true, problem.Conflict: true, problem.CursorInvalid: true,
	problem.TargetUnresolved: true, problem.WithheldByFilter: true, problem.FileTooLarge: true,
	problem.FileTypeRefused: true, problem.FileExternal: true, problem.FileNotInTarget: true, problem.FileChanged: true,
	problem.UseNotPermitted: true, problem.ProviderRule: true, // others may still use it
}

// ActivityRecorder notes call outcomes on their connection (store.Queries' ConnectionActivityOK and
// ConnectionActivityError), in the transaction q of the call's audit entry.
type ActivityRecorder interface {
	CallOK(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, now time.Time) error
	CallFailed(ctx context.Context, q *store.Queries, p store.ConnectionActivityErrorParams) error
}

// How often the activity row is rewritten: a connection's calls run concurrently and each writes in its audit
// transaction, so most of them must leave the row alone (and unlocked). last_ok_at moves at most once a minute
// unless a failure is newer; the failure last recorded (same code, refusal and detail) is rewritten at most every 5
// seconds unless a success is newer; a benign failure (BenignActivity) at most once a minute, whatever came before.
const (
	activityOKEvery     = time.Minute
	activityErrorEvery  = 5 * time.Second
	activityBenignEvery = time.Minute
)

// StoreActivity is the ActivityRecorder of the gateway: the connection_activity table.
type StoreActivity struct{}

// CallOK implements ActivityRecorder.
func (StoreActivity) CallOK(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, now time.Time) error {
	return q.ConnectionActivityOK(ctx, string(wsp), string(con), now, now.Add(-activityOKEvery))
}

// CallFailed implements ActivityRecorder.
func (StoreActivity) CallFailed(ctx context.Context, q *store.Queries, p store.ConnectionActivityErrorParams) error {
	p.Benign = BenignActivity[problem.Code(p.Code)]
	p.ErrorBefore = p.Now.Add(-activityErrorEvery)
	if p.Benign {
		p.ErrorBefore = p.Now.Add(-activityBenignEvery)
	}
	return q.ConnectionActivityError(ctx, p)
}

// recordOK notes a completed call. Nothing to note for a call without a connection.
func (r *run) recordOK(ctx context.Context, q *store.Queries) error {
	if r.p.cfg.Activity == nil || r.def.Connection.ID == "" {
		return nil
	}
	return r.p.cfg.Activity.CallOK(ctx, q, r.pr.Workspace, r.def.Connection.ID, r.p.cfg.Clock.Now().UTC())
}

// recordError notes a failed call: every failure once execution started (sent), and before it the refusals of
// preSendActivity.
func (r *run) recordError(ctx context.Context, q *store.Queries, ke *kelso.Error, sent bool) error {
	if r.p.cfg.Activity == nil || r.def.Connection.ID == "" || (!sent && !preSendActivity[ke.Code]) {
		return nil
	}
	now := r.p.cfg.Clock.Now().UTC()
	var until *time.Time
	if ke.Code == problem.RateLimited || ke.Refusal == grant.RefusalRateLimited {
		wait := ke.RetryAfter
		if wait <= 0 {
			wait = kit.DefaultRetryAfter * time.Second
		}
		t := now.Add(wait)
		until = &t
	}
	op := ""
	if r.def.Op.ID != "" {
		op = opName(r.def.Op)
	}
	return r.p.cfg.Activity.CallFailed(ctx, q, store.ConnectionActivityErrorParams{
		WorkspaceID: string(r.pr.Workspace), ConnectionID: string(r.def.Connection.ID), Now: now,
		Code: capText(string(ke.Code), maxActivityCode), Detail: capText(ke.Detail, maxActivityDetail),
		Refusal: capText(ke.Refusal, maxActivityCode), Op: capText(op, maxActivityOp),
		Call: capText(string(r.call), maxActivityCode), RateLimitedUntil: until,
	})
}

// capText cuts s to at most n bytes on a rune boundary.
func capText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// logRefusal appends a refusal's or a failure's audit entry and notes it in the connection's activity.
func (r *run) logRefusal(ctx context.Context, q *store.Queries, e core.AuditEntry, ke *kelso.Error, sent bool) error {
	if err := r.recordError(ctx, q, ke, sent); err != nil {
		return err
	}
	return r.p.cfg.Audit.Append(ctx, q, e)
}
