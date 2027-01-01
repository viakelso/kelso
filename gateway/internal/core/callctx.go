package core

import (
	"context"
	"encoding/json"
	"time"

	"viakelso.com/kelso/pkg/manifest"
)

// callKey carries the id of the call being run.
type callKey struct{}

// WithCall returns ctx carrying the id of the call the pipeline is running. The op runtime signs and audits the
// call's declared reads (kit.Read) under it, so reconciliation finds each read's receipt on an entry of the same
// call.
func WithCall(ctx context.Context, id CallID) context.Context {
	return context.WithValue(ctx, callKey{}, id)
}

// CallOf returns the call id WithCall attached, if any.
func CallOf(ctx context.Context) (CallID, bool) {
	id, ok := ctx.Value(callKey{}).(CallID)
	return id, ok && id != ""
}

// screeningKey carries the workspace whose content is being screened.
type screeningKey struct{}

// WithScreening returns ctx for screening content of wsp. A watch batch and an approved call are screened without a
// principal in ctx, and the content filter's settings are the workspace's own.
func WithScreening(ctx context.Context, wsp WorkspaceID) context.Context {
	return context.WithValue(ctx, screeningKey{}, wsp)
}

// ScreeningFrom returns the workspace WithScreening attached, or the principal's; empty without either.
func ScreeningFrom(ctx context.Context) WorkspaceID {
	if wsp, ok := ctx.Value(screeningKey{}).(WorkspaceID); ok {
		return wsp
	}
	p, _ := PrincipalFrom(ctx)
	return p.Workspace
}

// intakeSourceKey carries the watch source whose batch intake is screening (23 Intake).
type intakeSourceKey struct{}

// IntakeSource is the watch source of the batch WatchIntake screens: its id, the user whose standing authority the
// source is (its root principal, which the broker's ceiling checks for its polls) and the broker that holds it.
// Screening at intake carries no principal; the content filter's author permission lookups (10 Source trust) run
// for the source instead, with the gateway as their actor, so every subscriber of a batch gets the same answer.
type IntakeSource struct {
	ID     SourceID
	Root   PrincipalID
	Broker BrokerID
	// Consumer is whom the source is for (Principal.ActsFor).
	Consumer string
	// WithoutAgent: the source's reads are for a use without an AI agent (Principal.Use).
	WithoutAgent bool
	// Begun has the numbers of the live check when the batch came.
	Begun Begun
}

// WithIntakeSource returns ctx carrying the watch source WatchIntake is screening a batch of.
func WithIntakeSource(ctx context.Context, s IntakeSource) context.Context {
	return context.WithValue(ctx, intakeSourceKey{}, s)
}

// IntakeSourceFrom returns the source WithIntakeSource attached, if any (with an id and a root).
func IntakeSourceFrom(ctx context.Context) (IntakeSource, bool) {
	s, ok := ctx.Value(intakeSourceKey{}).(IntakeSource)
	return s, ok && s.ID != "" && s.Root != ""
}

// PermissionCeilingError is the error of an author permission lookup (10 Source trust) the broker refused with
// ceiling_denied: the connection's ceiling doesn't allow Op, the connector's trust read op (its ops leave it out, or
// its root principals the lookup's root). The author stays untrusted until the broker host widens the ceiling (a
// change local to the broker host).
type PermissionCeilingError struct{ Op string }

func (e PermissionCeilingError) Error() string {
	return "the connection's broker ceiling doesn't allow " + e.Op + ", so authors' push access can't be looked up"
}

// renewalKey marks the run of a kept item's renewal (pipeline.Renew).
type renewalKey struct{}

// WithRenewal returns ctx marked as the run of a renewal the keeper asked for. Only pipeline.Renew sets it: a renew
// op (a manifest keep that renews through itself) resolves only under it, so its input is always the gateway's
// record of the item, never a caller's.
func WithRenewal(ctx context.Context) context.Context {
	return context.WithValue(ctx, renewalKey{}, true)
}

// IsRenewal reports whether ctx runs a renewal (WithRenewal).
func IsRenewal(ctx context.Context) bool { v, _ := ctx.Value(renewalKey{}).(bool); return v }

// endingKey marks the run that ends a kept item (pipeline.End).
type endingKey struct{}

// judgeKey carries the judge of a run (WithJudge).
type judgeKey struct{}

// Judge judges the call of a run again: as it was judged before it began, but by what holds now of the access, the policy and
// the session (05 The live check).
type Judge struct {
	// May says why the call may not go on. Every signer asks it before each order of the run.
	May func(ctx context.Context) error
	// Caller is who makes the call, as they stand now: a read that the call declares is decided for them.
	Caller func(ctx context.Context) (Principal, error)
	// Stopped is told why an order of the run wasn't signed, whichever check refused it. Optional.
	Stopped func(err error)
}

// WithJudge returns ctx for a run whose call j judges again.
func WithJudge(ctx context.Context, j Judge) context.Context {
	return context.WithValue(ctx, judgeKey{}, &j)
}

// JudgeFrom is the judge of ctx's run, nil when it has none.
func JudgeFrom(ctx context.Context) *Judge {
	j, _ := ctx.Value(judgeKey{}).(*Judge)
	return j
}

// WithEnding returns ctx marked as the run that ends a kept item of a connection the gateway has stopped. Only
// pipeline.End sets it: under it alone does an end op (a manifest keep's end) resolve, and only under it does anything
// run on a connection that is disabled or removed at the gateway, or of an owner who has left.
func WithEnding(ctx context.Context) context.Context {
	return context.WithValue(ctx, endingKey{}, true)
}

// IsEnding reports whether ctx ends a kept item (WithEnding).
func IsEnding(ctx context.Context) bool { v, _ := ctx.Value(endingKey{}).(bool); return v }

// browserKey marks the gateway's own call at a browser provider (pipeline.Browser).
type browserKey struct{}

// WithBrowser returns ctx marked as the gateway's own call of a browser provider's op with this role (pkg/manifest
// browsers.go). Only pipeline.Browser sets it, and such an op resolves only under it.
func WithBrowser(ctx context.Context, role string) context.Context {
	return context.WithValue(ctx, browserKey{}, role)
}

// BrowserRole is the role WithBrowser attached, "" for every other call.
func BrowserRole(ctx context.Context) string { v, _ := ctx.Value(browserKey{}).(string); return v }

// IsWindingUp reports whether ctx ends what kelso has at a service: a kept item, or a browser, for which the gateway also
// looks for browsers and asks what became of one. That works on a connection the gateway has stopped or removed too.
func IsWindingUp(ctx context.Context) bool {
	switch BrowserRole(ctx) {
	case manifest.BrowserEnd, manifest.BrowserStatus, manifest.BrowserFind:
		return true
	}
	return IsEnding(ctx)
}

// BrowserCall is one request the gateway makes at a browser provider on its own account.
type BrowserCall struct {
	Workspace WorkspaceID
	Provider  ConnectionID
	Root      PrincipalID // on whose authority: the only one in the chain
	Role      string      // manifest.BrowserStart and the others
	Input     json.RawMessage
	Session   string    // the browser session it is for, if there is one
	Run       string    // the stored attempt, if there is one
	Reason    string    // why it ends
	Until     time.Time // after which it may not be sent any more, if set
}

// destroyingKey marks an order to destroy a credential (admin.SendOrders).
type destroyingKey struct{}

// WithDestroying returns ctx marked as an order to destroy a credential in a broker pool's store. Only admin.SendOrders sets it. Such
// an order gives nobody access, so it is signed for a stopped workspace and one that is being deleted too.
func WithDestroying(ctx context.Context) context.Context {
	return context.WithValue(ctx, destroyingKey{}, true)
}

// IsDestroying reports whether ctx is an order to destroy a credential (WithDestroying).
func IsDestroying(ctx context.Context) bool { v, _ := ctx.Value(destroyingKey{}).(bool); return v }
