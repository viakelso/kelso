package pipeline

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen/detectors"
	"viakelso.com/kelso/screen/markers"
)

// Raw requests (31 Rules and reach): a REST or GraphQL request to a connected service that is not a typed op call. It
// runs through the same fixed stages as an op call. Describe is the classification (reach): an op route, a pinned
// query, a pattern or the protocol default. Decide is the same policy on the descriptor's class, the unknown-requests
// setting deciding a request nothing classified. A held request shows the approver the exact request, and runs as that
// one request once approved. Execute sends it under a grant for http.raw or graphql.raw, which the broker checks
// against its own classification, the fence and the ceiling. The response is {status, content_type, body}, screened
// with the field map of rawFieldMap: every string of the body goes through the detectors whatever its length, and the
// manifest's encoded fields are screened decoded.

// RawConnections finds the connection of a raw request: *catalog.Catalog implements it.
type RawConnections interface {
	RawConnection(ctx context.Context, p core.Principal, con string, grantOp string) (core.ConnectionRef, error)
}

// RawClassifier classifies a raw request: *opruntime.Runtime implements it.
type RawClassifier interface {
	ClassifyRaw(ctx context.Context, p core.Principal, con core.ConnectionID, tier core.Tier, in reach.Input,
		owner []manifest.Pattern) (reach.Call, core.RawRequest, error)
}

// PatternSource returns the owner's request patterns for a connection; latest reads them from the database, never from a
// cache. *policy.Engine implements it.
type PatternSource interface {
	Patterns(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, latest bool) ([]manifest.Pattern, error)
}

// RawCallRequest is one raw request as the API received it.
type RawCallRequest struct {
	Principal  core.Principal
	Connection string    // id or label
	Tier       core.Tier // core.TierHTTP or core.TierGraphQL
	Input      reach.Input
	DryRun     bool
}

func grantOpOf(t core.Tier) (op, scope string, ok bool) {
	switch t {
	case core.TierHTTP:
		return reach.OpHTTP, core.ScopeHTTPRaw, true
	case core.TierGraphQL:
		return reach.OpGraphQL, core.ScopeGraphQLRaw, true
	}
	return "", "", false
}

func isRaw(t core.Tier) bool { return t == core.TierHTTP || t == core.TierGraphQL }

// CallRaw runs a raw request through steps 1 to 12. A refused request returns a *kelso.Error carrying the call id;
// a held one returns StatusApprovalRequired.
func (p *Pipeline) CallRaw(ctx context.Context, req RawCallRequest) (CallResponse, error) {
	r := &run{p: p, call: core.CallID(ids.New(ids.PrefixCall)), pr: req.Principal}
	ctx = r.with(ctx)
	resp, err := r.raw1to6(ctx, req)
	if err != nil {
		return CallResponse{}, r.refuse(ctx, err)
	}
	if resp != nil {
		return *resp, nil
	}
	return r.execute(ctx, core.RunRequest{Call: r.call, Descriptor: r.desc, Decision: r.decision, Def: r.def,
		Input: r.input, DH: r.dh, Raw: r.raw})
}

func (r *run) raw1to6(ctx context.Context, req RawCallRequest) (*CallResponse, error) {
	p := r.p
	r.enter(StepAuthenticate)
	if r.pr.ID == "" || r.pr.Workspace == "" {
		return nil, kelso.New(problem.Unauthenticated, "")
	}
	grantOp, scope, ok := grantOpOf(req.Tier)
	if !ok {
		return nil, kelso.New(problem.InvalidInput, "tier")
	}
	r.desc.Tier = req.Tier // a refusal's entry names the tier from here on
	if !r.pr.HasScope(scope) {
		return nil, core.MissingScope(r.pr, scope)
	}
	r.enter(StepResolve)
	if p.cfg.RawConnections == nil || p.cfg.RawClassifier == nil {
		return nil, kelso.New(problem.NotFound, "op")
	}
	conn, err := p.cfg.RawConnections.RawConnection(ctx, r.pr, req.Connection, grantOp)
	if err != nil {
		return nil, err
	}
	r.def = core.OpDef{Connection: conn, Op: core.OpRef{ID: grantOp, Version: 1}}
	r.enter(StepDescribe)
	if err := r.describeRaw(ctx, req.Tier, req.Input); err != nil {
		return nil, err
	}
	if err := r.rawScope(); err != nil {
		return nil, err
	}
	r.enter(StepOutbound)
	if err := p.checkOutbound(ctx, r.desc, r.input); err != nil {
		return nil, err
	}
	r.enter(StepDecide)
	r.decision = p.cfg.Policy.Decide(ctx, r.desc, core.DecisionContext{DryRun: req.DryRun})
	r.decided = true
	if err := r.usable(ctx); err != nil {
		return nil, err
	}
	if req.DryRun {
		if err := r.logDryRun(ctx); err != nil {
			return nil, err
		}
		return &CallResponse{Call: r.call, Status: StatusDryRun, Decision: r.decision, DH: r.dh}, nil
	}
	switch r.decision.Outcome {
	case core.OutcomeAllow:
		return nil, nil
	case core.OutcomeAsk, core.OutcomeAskJudge:
		r.decision.Outcome = core.OutcomeAsk
	default:
		return nil, r.countsAs(core.Denial(r.decision))
	}
	r.enter(StepApprove)
	h := core.HoldRequest{Call: r.call, Descriptor: r.desc, Decision: r.decision, DH: r.dh, Summary: r.summary,
		Input: r.input, N: 1, RH: r.raw.RH, Preview: r.maskPreview(ctx, kit.Preview{Text: rawPreview(r.raw)})}
	h.Origin, h.Scopes = r.origin(), r.def.Scopes
	a, err := p.cfg.Approvals.Hold(ctx, h)
	if err != nil {
		return nil, err
	}
	r.emit(ctx, Event{Type: "approval.requested", Approval: a.ID})
	return &CallResponse{Call: r.call, Status: StatusApprovalRequired, Decision: r.decision, DH: r.dh, Approval: &a}, nil
}

// describeRaw classifies the request with the owner's patterns and sets the run's descriptor, input, summary, dh
// and raw request.
func (r *run) describeRaw(ctx context.Context, tier core.Tier, in reach.Input) error {
	p := r.p
	var owner []manifest.Pattern
	if p.cfg.Patterns != nil {
		// Without an active policy there are no patterns, and the decision denies anyway. Any other failure refuses
		// the request: classified without the owner's patterns, a GET a write pattern names would be a read.
		var err error
		owner, err = p.cfg.Patterns.Patterns(ctx, r.pr.Workspace, r.def.Connection, false)
		if err != nil && kelso.CodeOf(err) != problem.NotFound {
			return err
		}
	}
	call, raw, err := p.cfg.RawClassifier.ClassifyRaw(ctx, r.pr, r.def.Connection.ID, tier, in, owner)
	if err != nil {
		return err
	}
	input, err := in.Marshal()
	if err != nil {
		return kelso.New(problem.InvalidInput, "body")
	}
	op := call.Op
	r.desc = core.Descriptor{Workspace: r.pr.Workspace, Connection: r.def.Connection, Tier: tier,
		Action: core.ActionCall, Op: &op, HTTP: call.HTTP, GraphQL: call.GraphQL, Args: map[string]any{},
		Targets: map[string][]string{}, Principal: r.pr, Session: core.SessionRef{ID: r.pr.Session, Taint: core.TaintNone},
		Now: p.cfg.Clock.Now()}
	r.def.Op.Kind, r.def.Op.Risk, r.def.Op.Effects, r.def.Op.Wire = op.Kind, op.Risk, op.Effects, manifest.WireSingle
	r.input, r.raw = input, &raw
	r.summary = rawSummary(call)
	r.def.Title = r.summary
	dh, err := dhOf(r.pr.Workspace, r.def, input)
	if err != nil {
		return hashRefusal("body", err)
	}
	r.dh = [32]byte(dh)
	return nil
}

// rawScope refuses a raw request that isn't recognised as a read to a login without ops:write, whatever policy and
// ceiling allow: loosening them never turns a login that reads into one that writes. The grant's kind decides, so a
// GraphQL document the broker counts as a write is one here too.
func (r *run) rawScope() error {
	if r.raw.GrantKind != manifest.KindRead && !r.pr.HasScope(core.ScopeOpsWrite) {
		return core.RawNeedsWrite(r.pr)
	}
	return nil
}

// countsAs adds to a refusal of a raw request that counts as several operations, by the policy or a ceiling, which they are. Who may
// do one of them learns that way what to call instead: the path is refused for the sake of another. Not where the login's own limit
// on the connection refuses (core.RuleMay): that is about what kind of action the request is, whichever operation it is called as.
// A path with a "/" too many counts as the operation and as what the path itself is (core.OpRef.Near), and can be written without.
func (r *run) countsAs(err error) error {
	var ke *kelso.Error
	if !isRaw(r.desc.Tier) || r.desc.Op == nil || !errors.As(err, &ke) || ke.Rule == core.RuleMay ||
		ke.Code != problem.PolicyDenied && ke.Code != problem.CeilingDenied && ke.Refusal != grant.RefusalCeilingDenied {
		return err
	}
	var says string
	switch op := r.desc.Op; {
	case op.Near != nil:
		itself := op.ID
		if !op.Known() {
			itself = "a request kelso doesn't recognise"
		}
		says = `with the "/" at its end this path counts as ` + strings.Join(countedOps(*op.Near), " and ") + " and as " + itself +
			` together; write the path without that "/"`
	case len(op.Candidates) > 1:
		says = "a raw request here counts as " + strings.Join(countedOps(*op), " and ") +
			" together; if you need only one of them, call that operation"
	default:
		return err
	}
	c := *ke
	c.Detail = strings.TrimPrefix(c.Detail+"; ", "; ") + says
	return &c
}

// countedOps are the ids of the operations a raw request on op's route counts as.
func countedOps(op core.OpRef) []string {
	if len(op.Candidates) == 0 {
		return []string{op.ID}
	}
	ids := make([]string, len(op.Candidates))
	for i, ref := range op.Candidates {
		ids[i], _, _ = strings.Cut(ref, "@")
	}
	return ids
}

// rawSummary names a raw request without its content, made safe (SafeSummary): the operation type and roots of a
// GraphQL request; the method and the path template of an HTTP request a route or pattern classified, or else its
// path. The path is made safe segment by segment, so a path longer than a key (any GitHub repository path) still
// reads as a path, and only a segment that looks like a secret is "[redacted]".
func rawSummary(c reach.Call) string {
	if g := c.GraphQL; g != nil {
		return SafeSummary("GraphQL " + g.Type + " " + strings.Join(g.Roots, ", "))
	}
	path := c.Template
	if path == "" {
		path = c.Path
	}
	// The detectors read the whole path, as some need the words around a value ("reset-password/token/…"), and
	// every segment a hit reaches is redacted; each segment is then made safe on its own as well.
	path = strings.ToValidUTF8(path, "\uFFFD")
	spans := detectors.Detect(path, summaryKinds)
	segs := strings.Split(path, "/")
	at := 0
	for i, seg := range segs {
		start, end := at, at+len(seg)
		at = end + 1
		if slices.ContainsFunc(spans, func(sp detectors.Span) bool { return sp.Start < end && sp.End > start }) {
			segs[i] = "[redacted]"
			continue
		}
		segs[i] = SafeSummary(seg)
	}
	out := SafeSummary(c.Method) + " " + strings.Join(segs, "/")
	if r := []rune(out); len(r) > MaxSummary {
		out = string(r[:MaxSummary-1]) + "…"
	}
	return out
}

// rawPreview is what the approver sees of a held raw request: the request line and its body as sent. A body that
// isn't UTF-8 text can't be shown; its content type, length and SHA-256 name the exact bytes the request hash binds.
func rawPreview(raw *core.RawRequest) string {
	var b strings.Builder
	b.WriteString(raw.Method + " " + raw.URL)
	if len(raw.Body) > 0 {
		b.WriteString("\n\n")
		if utf8.Valid(raw.Body) {
			b.Write(raw.Body)
		} else {
			sum := sha256.Sum256(raw.Body)
			fmt.Fprintf(&b, "[binary body: %s, %d bytes, sha256 %x]", SafeSummary(raw.Header.Get("Content-Type")), len(raw.Body), sum)
		}
	}
	return b.String()
}

// approvedRaw prepares an approved raw request's run: the connection must still be visible, and the stored request
// must classify as it did when it was held (an owner pattern or the manifest may have changed since). It then runs
// as the one request the approver saw.
func (r *run) approvedRaw(ctx context.Context, cl core.Claimed) (core.RunRequest, error) {
	p := r.p
	r.enter(StepResolve)
	grantOp, _, ok := grantOpOf(cl.Descriptor.Tier)
	if !ok || p.cfg.RawConnections == nil || p.cfg.RawClassifier == nil || cl.Descriptor.Op == nil {
		return core.RunRequest{}, kelso.New(problem.NotFound, "op")
	}
	conn, err := p.cfg.RawConnections.RawConnection(ctx, r.pr, string(cl.Descriptor.Connection.ID), grantOp)
	if err != nil {
		return core.RunRequest{}, err
	}
	r.def = core.OpDef{Connection: conn, Op: core.OpRef{ID: grantOp, Version: 1}}
	r.enter(StepDescribe)
	var in reach.Input
	if err := decodeNumbers(cl.Input, &in); err != nil {
		return core.RunRequest{}, kelso.New(problem.InvalidInput, "input")
	}
	if err := r.describeRaw(ctx, cl.Descriptor.Tier, in); err != nil {
		return core.RunRequest{}, err
	}
	if err := r.rawScope(); err != nil {
		return core.RunRequest{}, err
	}
	if !sameClass(*r.desc.Op, *cl.Descriptor.Op) {
		return core.RunRequest{}, kelso.New(problem.Conflict, "the request classifies differently than when it was approved")
	}
	// The approver approved one exact request (its URL, headers and body, the statement's rh): a request built
	// differently now (the connection's config moved the raw base, or the GraphQL document serialises otherwise)
	// is not the one approved.
	if !bytes.Equal(r.raw.RH, cl.RH) {
		return core.RunRequest{}, kelso.New(problem.Conflict, "the request is not the one that was approved")
	}
	r.desc, r.summary = cl.Descriptor, cl.Approval.Summary
	if cl.Decision.Outcome != core.OutcomeAllow {
		return core.RunRequest{}, r.countsAs(core.Denial(cl.Decision))
	}
	return core.RunRequest{Call: r.call, Descriptor: cl.Descriptor, Decision: cl.Decision, Def: r.def,
		Input: cl.Input, DH: r.dh, Approval: r.approval, Raw: r.raw}, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func sameClass(a, b core.OpRef) bool {
	return a.ID == b.ID && a.Version == b.Version && a.Kind == b.Kind && a.Risk == b.Risk &&
		a.ClassifiedBy == b.ClassifiedBy && slices.Equal(a.Effects, b.Effects) && slices.Equal(a.Candidates, b.Candidates) &&
		(a.Near == nil) == (b.Near == nil) && (a.Near == nil || sameClass(*a.Near, *b.Near))
}

// rawFields are a raw call's audit fields: the class and the request's shape, never its query text, variables or
// body.
func (r *run) rawFields(f map[string]any) {
	if o := r.desc.Op; o != nil {
		f["class"] = classFields(*o)
	}
	if h := r.desc.HTTP; h != nil {
		f["http"] = map[string]any{"method": h.Method, "path": h.Path}
	}
	if g := r.desc.GraphQL; g != nil {
		f["graphql"] = map[string]any{"type": g.Type, "roots": g.Roots, "operation_name": g.OperationName}
	}
}

// classFields is the whole class, so a replay of the decision (policyreplay) decides on what was decided then.
func classFields(o core.OpRef) map[string]any {
	c := map[string]any{"by": o.ClassifiedBy, "kind": o.Kind, "risk": o.Risk, "effects": nonNil(o.Effects),
		"flow": nonNil(o.Flow)}
	if o.Explicit {
		c["explicit"] = true
	}
	if o.ID != "" {
		c["id"] = opName(o)
		if o.ClassifiedBy == manifest.ByPattern {
			c["id"] = o.ID
		}
	}
	if len(o.Candidates) > 0 {
		c["candidates"] = o.Candidates
	}
	if o.Near != nil {
		c["near"] = classFields(*o.Near)
	}
	return c
}

// rawFieldMap is the field map of a raw response ({status, content_type, body}): every string runs through the
// detectors whatever its length (AllStrings: a code in a short snippet or subject is removed as in a typed op's
// body), and the manifest's field map for the request (core.RawRequest.Content), its paths moved under "body", adds
// free text, authors, items and encoded fields. Scope paths stay as written: they resolve against an item first.
func rawFieldMap(c *manifest.ContentMap) *manifest.ContentMap {
	// A binary body the files rules let through (body_base64) is an encoded field too: what decodes to text is
	// screened, and what doesn't is withheld under a never_pass lock (Drive's binary content on the Google
	// connection's mailbox lock), as an encoded field the manifest declares.
	bin := manifest.EncodedField{Key: "body_base64", Encoding: manifest.EncodingBase64}
	fm := &manifest.ContentMap{AllStrings: true, Encoded: []manifest.EncodedField{bin}}
	if c == nil {
		return fm
	}
	under := func(p string) string {
		switch {
		case p == "":
			return "body"
		case strings.HasPrefix(p, "["):
			return "body" + p
		}
		return "body." + p
	}
	for _, p := range c.FreeText {
		fm.FreeText = append(fm.FreeText, under(p))
	}
	if len(c.Authors) > 0 {
		fm.Authors = map[string]string{}
		for k, v := range c.Authors {
			fm.Authors[under(k)] = under(v)
		}
	}
	if len(c.PII) > 0 {
		fm.PII = map[string]string{}
		for k, v := range c.PII {
			fm.PII[under(k)] = v
		}
	}
	if c.Conf != nil {
		conf := *c.Conf
		if conf.FromField != "" {
			conf.FromField = under(conf.FromField)
		}
		fm.Conf = &conf
	}
	if c.Item != nil {
		it := *c.Item
		it.Path = under(it.Path)
		fm.Item = &it
	}
	fm.Scope = c.Scope
	fm.Encoded = append(slices.Clone(c.Encoded), bin)
	return fm
}

// rawBinaryWithheld reports a binary body the content filter withheld (a never_pass lock covers it, and no screening
// reads bytes that aren't text) as the files rules' withholdings are: body_base64 goes, and withheld names the
// problem code withheld_by_filter, so a client reads one field for every reason a fetched body wasn't passed on.
// The screening block still lists body_base64 as withheld (unreadable, or filter-unavailable).
func rawBinaryWithheld(out json.RawMessage) json.RawMessage {
	var o map[string]json.RawMessage
	if json.Unmarshal(out, &o) != nil {
		return out
	}
	var b string
	if json.Unmarshal(o["body_base64"], &b) != nil || !markers.Unavailable(b) {
		return out
	}
	delete(o, "body_base64")
	o["withheld"] = json.RawMessage(`"` + string(problem.WithheldByFilter) + `"`)
	next, err := json.Marshal(o)
	if err != nil {
		return out
	}
	return next
}
