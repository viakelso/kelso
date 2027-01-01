package pipeline

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// ScreenRead screens the output of a declared op read made for an approval preview (kit.ReadOp) as a call of that read
// op on the connection would be screened: the op must still resolve for the principal (visibility and token
// constraints), and its output goes through the op's field map and the connection's data rules (label and other content
// scopes included) with the content filter. What a rule withholds from a read is withheld from the preview built on it.
// No work session is touched and no taint is observed: the output reaches op code and, through the preview, the
// approver, never the requester. It implements opruntime.ReadScreen; an error fails the preview closed.
func (p *Pipeline) ScreenRead(ctx context.Context, pr core.Principal, con core.ConnectionID, opID string, version int,
	out json.RawMessage) (json.RawMessage, error) {
	def, _, err := p.cfg.Catalog.Resolve(ctx, pr, string(con), opID, version)
	if err != nil {
		return nil, err
	}
	fm := manifest.ContentMap{}
	if p.cfg.FieldMaps != nil {
		if m, err := p.cfg.FieldMaps.FieldMap(ctx, pr.Workspace, def); err == nil && m != nil {
			fm = *m
		}
	}
	fc, err := p.filterConnection(ctx, pr, def)
	if err != nil {
		return nil, err
	}
	op := screen.Op{ID: def.Op.ID, Version: def.Op.Version, PrincipalKind: string(pr.Kind), Roles: pr.Roles, App: pr.App, Of: pr.Of()}
	filtered, _ := p.cfg.Filter.FilterResponse(core.WithScreening(ctx, pr.Workspace), fc, op, fm, out)
	return filtered.JSON, nil
}

// AuthorizeRead decides a declared read as a call of the read op opID@version on connection con by pr with input (steps
// 2 to 5): the op must resolve for the principal (visibility, token constraints) and be a read, the principal must hold
// ops:read, its Describe must accept the input (canonical targets, the session's taint through the configured runtime),
// the outbound checks must pass and the policy engine must allow it outright (rules, modes, floor, taint gate, masking
// guard). Ask is a refusal: a declared read can't be held. It implements opruntime.ReadAuthorizer; nothing is logged
// here (the runtime audits the refusal) and no session is touched.
func (p *Pipeline) AuthorizeRead(ctx context.Context, pr core.Principal, con core.ConnectionID, opID string, version int,
	input json.RawMessage) error {
	return p.decideRead(ctx, pr, con, opID, version, input, false)
}

// AuthorizeDownloadRead decides the reads of a download op's metadata step in Describe by a pre-decision of the
// download op opID@version: as AuthorizeRead decides a declared read, on the same principal and input with deliver
// forced to metadata and the op's Describe run under opruntime.WithPreDecision (no metadata step, so no recursion and
// no files gate). A deny refuses; allow or ask permits the reads, whose answer only builds the descriptor the full
// decision is made on. The op must be a download op. It implements opruntime.DownloadReadAuthorizer.
func (p *Pipeline) AuthorizeDownloadRead(ctx context.Context, pr core.Principal, con core.ConnectionID, opID string,
	version int, input json.RawMessage) error {
	in, err := deliverMetadata(input)
	if err != nil {
		return err
	}
	return p.decideRead(opruntime.WithPreDecision(ctx), pr, con, opID, version, in, true)
}

// AuthorizeWriteRead decides a declared read a write makes in its Preview, Plan or Run (opruntime write_reads.go) by a
// pre-decision of the read op opID@version on connection con by pr with input: the read op must resolve on the
// connection (visibility and connection constraints; the token's op constraints and a limit that leaves reading out are
// not applied: the write's call covers the read) and be a read, its Describe must accept the input, the outbound checks
// must pass, and policy must not deny it (allow or ask permit it, as a download's pre-decision does). A deny is the error, with its rule. bound
// reports whether the read's canonical targets are bound to the write's (writeTargets): a read that isn't is decided
// again as the requester's own read by the runtime. A renewal's bound read and an ending's reads don't ask the policy
// (KeeperRule). ops:read is not required here. It implements
// opruntime.WriteReadAuthorizer.
func (p *Pipeline) AuthorizeWriteRead(ctx context.Context, pr core.Principal, con core.ConnectionID, opID string,
	version int, input json.RawMessage, writeTargets map[string][]string) (bool, error) {
	pr.Constraints.Ops = nil // the write's call covers its declared read ops; connection constraints still apply
	pr.Constraints = pr.Constraints.WithRead(con)
	pr.Ceiling = pr.Ceiling.Including(opID) // likewise; its connectors and permissions still apply
	if core.IsRenewal(ctx) {
		pr.Ceiling = nil // a draft that isn't moved on posts by itself, whatever its app may do by now
	}
	def, op, err := p.cfg.Catalog.Resolve(ctx, pr, string(con), opID, version)
	if err != nil {
		return false, err
	}
	if op == nil || def.Op.Kind != manifest.KindRead {
		return false, kelso.New(problem.NotFound, "op")
	}
	if len(input) == 0 {
		input = json.RawMessage("{}")
	}
	desc, _, err := p.cfg.Runtime.Describe(ctx, pr, def, op, input)
	if err != nil {
		return false, err
	}
	desc.Now = p.cfg.Clock.Now()
	if err := p.checkOutbound(ctx, desc, input); err != nil {
		return false, err
	}
	bound := opruntime.BoundToWrite(desc.Targets, writeTargets)
	if core.IsEnding(ctx) || core.IsRenewal(ctx) && bound {
		// KeeperRule decided the renewal or the ending as a whole. A rule for the person who has left, or a stricter one
		// since, must neither keep an item alive nor let it act by itself. Nobody gets to see what the read answers.
		return bound, nil
	}
	d := p.cfg.Policy.Decide(ctx, desc, core.DecisionContext{Latest: true})
	switch d.Outcome {
	case core.OutcomeAllow, core.OutcomeAsk, core.OutcomeAskJudge:
		return bound, nil
	default:
		return false, core.Denial(d)
	}
}

// deliverMetadata returns a download op's input with deliver set to metadata.
func deliverMetadata(input json.RawMessage) (json.RawMessage, error) {
	m := map[string]json.RawMessage{}
	if len(input) > 0 {
		if err := json.Unmarshal(input, &m); err != nil || m == nil {
			return nil, kelso.New(problem.InvalidInput, "input")
		}
	}
	m["deliver"] = json.RawMessage(`"metadata"`)
	return json.Marshal(m)
}

// decideRead is AuthorizeRead (pre false) and AuthorizeDownloadRead (pre: a download op, and ask permits).
func (p *Pipeline) decideRead(ctx context.Context, pr core.Principal, con core.ConnectionID, opID string, version int,
	input json.RawMessage, pre bool) error {
	def, op, err := p.cfg.Catalog.Resolve(ctx, pr, string(con), opID, version)
	if err != nil {
		return err
	}
	if op == nil || def.Op.Kind != manifest.KindRead || pre && def.Op.Transfer != core.TransferDownload {
		return kelso.New(problem.NotFound, "op")
	}
	if !pr.HasScope(core.ScopeOpsRead) {
		return core.MissingScope(pr, core.ScopeOpsRead)
	}
	if len(input) == 0 {
		input = json.RawMessage("{}")
	}
	desc, _, err := p.cfg.Runtime.Describe(ctx, pr, def, op, input)
	if err != nil {
		return err
	}
	desc.Now = p.cfg.Clock.Now()
	if err := p.checkOutbound(ctx, desc, input); err != nil {
		return err
	}
	d := p.cfg.Policy.Decide(ctx, desc, core.DecisionContext{Latest: true})
	switch d.Outcome {
	case core.OutcomeAllow:
		return nil
	case core.OutcomeAsk, core.OutcomeAskJudge:
		if pre { // the download is held after Describe; its metadata read only builds what the approver sees
			return nil
		}
		e := kelso.New(problem.PolicyDenied, "the read op asks for approval; a declared read can't be held")
		if len(d.Rules) > 0 {
			e.Rule = d.Rules[0]
		}
		return e
	default:
		return core.Denial(d)
	}
}
