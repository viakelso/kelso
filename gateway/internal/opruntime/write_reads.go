package opruntime

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

// Declared reads of a write are authorized as part of the write, as a download's metadata reads are by the download
// decision (download_reads.go):
//
//   - The reads a write makes in its Preview, Plan and Run (the lookups and checks before its write: the issue, the
//     page, the post, the chat) are decided by a pre-decision of their read op (WriteReadAuthorizer): the read op's
//     Describe and policy on the read's input for the requester, with the session's taint. A deny refuses the read and
//     the write with it (policy_denied). Allow or ask permits the read when it is bound to the write's target: every
//     target field the read shares with the write (canonical values, the write's descriptor) is one of the write's
//     values. The decision that permits the write's call covers such a read: it needs no ops:read scope and no
//     token op constraint of its own (a token limited to the write, or to ops:write, still runs it), and it is
//     audited as a declared read of that call with read.authorized_by write_pre_decision.
//   - A read the write's target doesn't bind (a field the write doesn't name with another value) is decided as the
//     requester's own read: ops:read, the token's constraints, and an outright allow.
//   - Either way the read stays inside the connection's ceiling: the broker checks its grant (class read, the read
//     op) against the ceiling's ops and access, as any read.
//   - Describe's reads (canonicalisers, before the decision) are still decided as calls of their read op. Only a limit
//     that leaves reading out on the connection doesn't count for them, if it allows what the write does.

// AuthorizedByWrite is read.authorized_by on the audit entry of a write's declared read authorized as part of it.
const AuthorizedByWrite = "write_pre_decision"

// AuthorizedByUpkeep is the same when the write is the gateway's own renewal or ending of an item it keeps: the policy wasn't asked.
const AuthorizedByUpkeep = "upkeep"

// WriteReadAuthorizer decides a write's declared read by a pre-decision of the read op opID@version on connection con
// by p with input. It returns an error when that decision denies (or the read op doesn't resolve or describe for
// p's connection); otherwise bound reports whether the read's targets are bound to the write's (writeTargets, the
// write's canonical targets). Token op constraints and the ops:read scope are not checked: the write's call covers a
// bound read. *pipeline.Pipeline implements it (AuthorizeWriteRead).
type WriteReadAuthorizer interface {
	AuthorizeWriteRead(ctx context.Context, p core.Principal, con core.ConnectionID, opID string, version int,
		input json.RawMessage, writeTargets map[string][]string) (bound bool, err error)
}

// WriteReadAuthorizerFunc adapts a function to WriteReadAuthorizer.
type WriteReadAuthorizerFunc func(ctx context.Context, p core.Principal, con core.ConnectionID, opID string, version int,
	input json.RawMessage, writeTargets map[string][]string) (bool, error)

// AuthorizeWriteRead implements WriteReadAuthorizer.
func (f WriteReadAuthorizerFunc) AuthorizeWriteRead(ctx context.Context, p core.Principal, con core.ConnectionID,
	opID string, version int, input json.RawMessage, writeTargets map[string][]string) (bool, error) {
	return f(ctx, p, con, opID, version, input, writeTargets)
}

// BoundToWrite reports whether a read's canonical targets are bound to a write's: every target field both name
// takes, in the read, only values the write names.
func BoundToWrite(read, write map[string][]string) bool {
	for k, vs := range read {
		wv, ok := write[k]
		if !ok {
			continue
		}
		for _, v := range vs {
			if !slices.Contains(wv, v) {
				return false
			}
		}
	}
	return true
}

type writeTargetsKey struct{}

// WithWriteTargets marks ctx as a held write's Preview or Plan with the write's canonical targets (its descriptor's):
// the declared reads they make are authorized as part of the write. The pipeline sets it when it holds a write; Run
// takes them from its descriptor.
func WithWriteTargets(ctx context.Context, targets map[string][]string) context.Context {
	if targets == nil {
		targets = map[string][]string{}
	}
	return context.WithValue(ctx, writeTargetsKey{}, targets)
}

// writeTargetsOf returns the targets WithWriteTargets set, nil when none.
func writeTargetsOf(ctx context.Context) map[string][]string {
	t, _ := ctx.Value(writeTargetsKey{}).(map[string][]string)
	return t
}

// forWrite sets rd to authorize its declared reads as part of the write op with the given targets: only for a write
// op (not a download, whose reads its own decision covers) and when the runtime has a WriteReadAuthorizer.
func (rd *reader) forWrite(targets map[string][]string) *reader {
	if targets != nil && rd.op.Kind == manifest.KindWrite && rd.rt.cfg.WriteReads != nil {
		rd.write = targets
	}
	return rd
}

type byWriteKey struct{}

// authorizedByWrite marks ctx as carrying a declared read authorized as part of the write, for its audit entries.
func authorizedByWrite(ctx context.Context) context.Context {
	return context.WithValue(ctx, byWriteKey{}, true)
}

func isAuthorizedByWrite(ctx context.Context) bool {
	v, _ := ctx.Value(byWriteKey{}).(bool)
	return v
}

// screenPrincipal is the principal a preview's op read is screened for: the requester, without its token's op
// constraints and without a limit that leaves reading out when the read was authorized as part of the write (the write's
// call covers the read op; data rules, visibility and the connection constraints still apply).
func (rd *reader) screenPrincipal(ctx context.Context) core.Principal {
	p := rd.p
	if isAuthorizedByWrite(ctx) {
		p.Constraints.Ops = nil
		p.Constraints = p.Constraints.WithRead(rd.conn.Ref.ID)
	}
	return p
}

// nonNil returns t, or an empty map for nil: a write's Run with no targets still authorizes its reads as part of it.
func nonNil(t map[string][]string) map[string][]string {
	if t == nil {
		return map[string][]string{}
	}
	return t
}

// ownNot reports whether a read rd permitted as part of the write was not also the requester's own outright allow
// (ownChecked).
func (rd *reader) ownNot() bool {
	rd.mu.Lock()
	defer rd.mu.Unlock()
	return rd.notOwn
}

// UnplannedError is the error of a write's Plan or Preview that failed after a declared read the write's decision
// permitted but the requester couldn't make as its own read (ownChecked): a conflict with the item's update time, an
// id the service doesn't know, a failed read. Returned to the caller, it would tell what the read saw (a field's
// value, the item's time, whether an id exists), so the pipeline holds the write like any instead (with Err shown to
// the approver only) and the approved run meets the error again. Errors from the input alone, or after reads that
// were all the requester's own outright allow, and refusals that decide the call (Err.final: a denied read, the
// broker's route refusal) are returned as they are.
type UnplannedError struct {
	Err error
}

func (e *UnplannedError) Error() string { return "unplanned: " + e.Err.Error() }
func (e *UnplannedError) Unwrap() error { return e.Err }

// heldIfNotOwn wraps err in an UnplannedError when one of rd's reads was permitted only as part of the write and
// err doesn't decide the call on its own (a final read refusal).
func (rd *reader) heldIfNotOwn(err error) error {
	if err == nil || !rd.ownNot() {
		return err
	}
	if f := rd.failure(); f != nil && f.final != nil {
		var ke *kelso.Error
		if errors.As(err, &ke) && ke == f.final {
			return err
		}
	}
	return &UnplannedError{Err: err}
}
