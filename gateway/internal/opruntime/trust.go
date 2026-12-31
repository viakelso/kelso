package opruntime

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// AuthorPush reports whether author may push to container ("owner/name") on connection con, for the content filter's
// trusted collaborators (10 Source trust). It runs the connector's trust read op (kit.AuthorTrust) as its own audited
// read with purpose trust, for the caller p of the op opID@version whose output is screened: decided by policy as
// p's read of the read op (ops:read and token constraints included), rate limited with p's declared reads and sent
// to the broker, which checks it against the read op and the connection's ceiling, like any declared read.
//
// Any failure is an error, and the caller counts the author as untrusted: a connector without a trust lookup, input
// the lookup can't name, a refused or failed read, or an answer that isn't push. A read the broker's ceiling refused
// is core.PermissionCeilingError.
func (r *Runtime) AuthorPush(ctx context.Context, p core.Principal, con core.ConnectionID, opID string, version int,
	container, author string) (bool, error) {
	return r.authorPush(ctx, p, nil, con, opID, version, container, author)
}

// IntakeAuthorPush is AuthorPush at watch intake, which screens for no principal: the read is made for the batch's
// watch source src with the gateway as its actor. Its grant's chain is the source's root, the user whose standing
// authority the source is (the root the broker's ceiling checks for the source's own polls); no person's policy or
// token decides it, since the source already reads the connection's items for that user; it goes to the source's
// broker, which checks it against the read op and the connection's ceiling; and its audit entry says actor system and
// names the source (AuthorizedByWatchSource). The answer is the same for every subscriber of the batch.
func (r *Runtime) IntakeAuthorPush(ctx context.Context, wsp core.WorkspaceID, src core.IntakeSource, con core.ConnectionID,
	opID string, version int, container, author string) (bool, error) {
	if wsp == "" || src.ID == "" || src.Root == "" {
		return false, kelso.New(problem.Internal, "intake permission lookup without a source")
	}
	root := core.PrincipalID(src.Root)
	p := core.Principal{Workspace: wsp, ID: root, Kind: root.Kind(), Chain: core.Chain{IDs: []core.PrincipalID{root}},
		ManagedEpoch: src.Begun.Stops, ManagedNarrowings: src.Begun.Narrowings, ActsFor: src.Consumer, WithoutAgent: src.WithoutAgent}
	return r.authorPush(ctx, p, &src, con, opID, version, container, author)
}

func (r *Runtime) authorPush(ctx context.Context, p core.Principal, src *core.IntakeSource, con core.ConnectionID,
	opID string, version int, container, author string) (bool, error) {
	conn, e, err := r.entry(ctx, p.Workspace, core.OpDef{Connection: core.ConnectionRef{ID: con},
		Op: core.OpRef{ID: opID, Version: version}})
	if err != nil {
		return false, err
	}
	t, ok := r.cfg.Registry.Trust(conn.Ref.Connector, conn.Major)
	if !ok {
		return false, kelso.New(problem.NotFound, "the connector reports no author permissions")
	}
	in, ok := t.Input(container, author)
	if !ok {
		return false, kelso.New(problem.InvalidInput, "author or repository")
	}
	input, err := json.Marshal(in)
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "trust read input")
	}
	var brk core.BrokerID
	if src != nil {
		brk = src.Broker
	}
	rd := r.newReader(ctx, p, conn, e, PurposeTrust, brk)
	rd.source = src
	out, err := rd.readOp(ctx, r.cfg.Clock.Now(), t.ReadOp, input)
	if err != nil || rd.failed() {
		if f := rd.failure(); f != nil && f.refusal == grant.RefusalCeilingDenied {
			return false, core.PermissionCeilingError{Op: t.ReadOp}
		}
		// A fixed error: the read's own (the service's text included) stays in its audit entry.
		return false, kelso.New(problem.UpstreamError, "the permission lookup failed")
	}
	return t.Push(out), nil
}

// trustRead resolves the read op of a trust lookup: the connector's trust read op, a read-only op of the manifest,
// which the caller may read itself (ownRead checks ops:read and token constraints).
func (rd *reader) trustRead(readOp string) (manifest.Op, error) {
	t, ok := rd.rt.cfg.Registry.Trust(rd.conn.Ref.Connector, rd.conn.Major)
	if !ok || readOp == "" || readOp != t.ReadOp {
		return manifest.Op{}, manifest.ErrReadUndeclared
	}
	e, ok := rd.rt.cfg.Registry.Op(rd.conn.Ref.Connector, rd.conn.Major, readOp, 0)
	if !ok {
		return manifest.Op{}, manifest.ErrReadUndeclared
	}
	if !manifest.ReadOnly(e.Op) {
		return manifest.Op{}, manifest.ErrReadNotRead
	}
	return e.Op, nil
}
