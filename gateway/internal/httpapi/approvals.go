package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/webauthn"
	"viakelso.com/kelso/pkg/evidence"
)

// MaxWait bounds a long poll on an approval.
const MaxWait = 60 * time.Second

// genApprovalView is an approval as its caller sees it: whether they may decide it, here or on the passkey page.
func (s *Server) genApprovalView(ctx context.Context, p core.Principal, v core.ApprovalView) gen.Approval {
	cd, pk := v.CanDecide, v.ByPasskey
	out := s.genApprovalFor(ctx, p, v.Approval, &cd)
	out.CanDecideWithPasskey = &pk
	return out
}

// genApprovalFor is a as p sees it: a person sees its whole bind; an agent or an app sees the service's hash of a file
// (core.DeciderBinds) only of an approval it may decide, whose statement it signs and compares. When that can't be
// checked the hash is left out: a may be the answer to a decision that stands.
func (s *Server) genApprovalFor(ctx context.Context, p core.Principal, a core.Approval, canDecide *bool) gen.Approval {
	decides := func() bool {
		ok, err := s.cfg.Approvals.MayDecide(ctx, p, a.ID)
		return err == nil && ok
	}
	out := genApproval(boundFor(p, s.withPolicyNames(ctx, a), decides), canDecide)
	if a.ServiceQuestion != nil && a.Withheld == nil && decides() {
		out.ServiceQuestion = genServiceQuestion(*a.ServiceQuestion)
	}
	return out
}

// nameRequesters adds the names of who asked to the approvals p reads. An agent or an app gets none: they don't learn
// what their people and the other devices are called. Names that can't be read are left out, the ids stand.
func (s *Server) nameRequesters(ctx context.Context, p core.Principal, as ...*gen.Approval) {
	if s.cfg.PrincipalNames == nil || len(as) == 0 || p.Kind != ids.KindUser && p.Kind != ids.KindDevice || p.App != "" {
		return
	}
	var list []string
	for _, a := range as {
		list = append(list, a.Requester.Leaf, a.Requester.Root)
		if a.Requester.App != nil {
			list = append(list, *a.Requester.App)
		}
	}
	slices.Sort(list)
	names, err := s.cfg.PrincipalNames(ctx, p.Workspace, slices.Compact(list))
	if err != nil {
		s.cfg.Log.Warn("approvals: the names of who asked can't be read", "err", err)
		return
	}
	for _, a := range as {
		r := &a.Requester
		r.LeafName, r.RootName = nonEmpty(displayLine(names[r.Leaf])), nonEmpty(displayLine(names[r.Root]))
		if r.App != nil {
			r.AppName = nonEmpty(displayLine(names[*r.App]))
		}
	}
}

func approvalPointers(as []gen.Approval) []*gen.Approval {
	out := make([]*gen.Approval, len(as))
	for i := range as {
		out[i] = &as[i]
	}
	return out
}

// boundFor is a with the part of its bind that p may see; decides, asked only when it matters, whether p may decide it.
func boundFor(p core.Principal, a core.Approval, decides func() bool) core.Approval {
	person := (p.Kind == ids.KindUser || p.Kind == ids.KindDevice) && p.App == ""
	if hidden := core.DeciderBinds(a.Op, a.Bind); len(hidden) > 0 && !person && !decides() {
		a.Bind = maps.Clone(a.Bind)
		for _, f := range hidden {
			delete(a.Bind, f)
		}
	}
	return a
}

func genApproval(a core.Approval, canDecide *bool) gen.Approval {
	out := gen.Approval{Id: string(a.ID), Call: string(a.Call), Connection: string(a.Connection), Target: a.Target(), Op: a.Op,
		Tier: gen.ApprovalTier(a.Tier), Effects: a.Effects, Critical: a.Critical, Summary: a.Summary,
		Status: gen.ApprovalStatus(a.Status), CreatedAt: a.CreatedAt, ExpiresAt: a.ExpiresAt, CanDecide: canDecide,
		Session: nonEmpty(string(a.Session)), ConnectionLabel: nonEmpty(a.ConnectionLabel), Tool: nonEmpty(a.Tool)}
	if out.Effects == nil {
		out.Effects = []string{}
	}
	out.Requester.Chain = make([]string, len(a.Requester.IDs))
	for i, id := range a.Requester.IDs {
		out.Requester.Chain[i] = string(id)
	}
	out.Requester.Root, out.Requester.Leaf = string(a.Requester.Root()), string(a.Requester.Leaf())
	out.Requester.App = nonEmpty(string(a.App))
	out.Requester.ActingUser = actingUser(a.ActingUser)
	if len(a.Bind) > 0 {
		b := a.Bind
		out.Bind = &b
	}
	if len(a.Rules) > 0 {
		r := a.Rules
		out.Rules = &r
	}
	out.DecidedAs, out.Withheld = optList(a.DecidedAs), genWithheld(a.Withheld)
	if a.Quorum > 0 {
		q := a.Quorum
		out.Quorum = &q
	}
	if a.PendingReason != "" {
		r := gen.PendingReason(a.PendingReason)
		out.PendingReason = &r
	}
	if len(a.Categories) > 0 {
		cs := make([]gen.ApprovalCategories, len(a.Categories))
		for i, c := range a.Categories {
			cs[i] = gen.ApprovalCategories(c)
		}
		out.Categories = &cs
	}
	if g := a.Group; g.Key != "" {
		out.Group = &gen.ApprovalGroup{Key: g.Key, Connection: string(g.Connection), Action: g.Action,
			ConnectionLabel: nonEmpty(g.ConnectionLabel), Service: nonEmpty(g.Service)}
	}
	pv := a.Preview
	if pv.Before != "" || pv.After != "" || pv.Text != "" || len(pv.RiskNotes) > 0 {
		out.Preview = &struct {
			After     *string   `json:"after,omitempty"`
			Before    *string   `json:"before,omitempty"`
			RiskNotes *[]string `json:"risk_notes,omitempty"`
			Text      *string   `json:"text,omitempty"`
		}{After: nonEmpty(pv.After), Before: nonEmpty(pv.Before), Text: nonEmpty(pv.Text)}
		if len(pv.RiskNotes) > 0 {
			rn := pv.RiskNotes
			out.Preview.RiskNotes = &rn
		}
	}
	if len(a.Decisions) > 0 {
		ds := make([]struct {
			ActingUser     *gen.ActingUser              `json:"acting_user,omitempty"`
			At             gen.Time                     `json:"at"`
			By             string                       `json:"by"`
			Comment        *string                      `json:"comment,omitempty"`
			Level          *gen.Level                   `json:"level,omitempty"`
			ServiceAnswers *gen.ServiceQuestionAnswers  `json:"service_answers,omitempty"`
			Verdict        gen.ApprovalDecisionsVerdict `json:"verdict"`
			ViaApp         *string                      `json:"via_app,omitempty"`
		}, len(a.Decisions))
		for i, d := range a.Decisions {
			ds[i].At, ds[i].By, ds[i].Comment = d.At, string(d.By), nonEmpty(d.Comment)
			ds[i].ViaApp = nonEmpty(string(d.ViaApp))
			ds[i].Verdict = gen.ApprovalDecisionsVerdict(d.Verdict)
			ds[i].ServiceAnswers = genServiceAnswers(d.Answers)
			if d.Level != "" {
				l := gen.Level(d.Level)
				ds[i].Level = &l
			}
		}
		out.Decisions = &ds
	}
	if len(a.Escapes) > 0 || a.Taint != "" || a.ConfMax != "" {
		out.Context = &struct {
			ConfMax *gen.ConfLabel `json:"conf_max,omitempty"`
			Escapes *[]string      `json:"escapes,omitempty"`
			Taint   *gen.Taint     `json:"taint,omitempty"`
		}{}
		if len(a.Escapes) > 0 {
			e := a.Escapes
			out.Context.Escapes = &e
		}
		if a.Taint != "" {
			t := gen.Taint(a.Taint)
			out.Context.Taint = &t
		}
		if a.ConfMax != "" {
			c := gen.ConfLabel(a.ConfMax)
			out.Context.ConfMax = &c
		}
	}
	if a.Result != nil {
		out.ResultSummary = nonEmpty(a.Result.Summary)
		out.ResultCode = nonEmpty(a.Result.Code)
	}
	if a.Kind != "" {
		kind := gen.ApprovalKind(a.Kind)
		out.Kind = &kind
	}
	if a.ServiceCall {
		yes := true
		out.ServiceCall = &yes
	}
	out.NextApproval = nonEmpty(string(a.NextApproval))
	out.ServiceCode, out.ServiceDetail = nonEmpty(a.ServiceCode), nonEmpty(a.ServiceDetail)
	if a.ServiceStatus != "" {
		status := gen.ApprovalServiceStatus(a.ServiceStatus)
		out.ServiceStatus = &status
	}
	out.File = genApprovalFile(a.File) // files_card.go
	return out
}

// ListApprovals lists the approvals the caller may see.
func (s *Server) ListApprovals(ctx context.Context, req gen.ListApprovalsRequestObject) (gen.ListApprovalsResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	f := core.ApprovalFilter{Cursor: str(req.Params.Cursor)}
	if req.Params.Limit != nil {
		f.Limit = *req.Params.Limit
	}
	if req.Params.Status != nil {
		for _, st := range *req.Params.Status {
			f.Status = append(f.Status, core.ApprovalStatus(st))
		}
	}
	f.Connection, f.Op = core.ConnectionID(str(req.Params.Connection)), str(req.Params.Op)
	f.Requester = core.PrincipalID(str(req.Params.Requester))
	if req.Params.Since != nil {
		f.Since = *req.Params.Since
	}
	if req.Params.Until != nil {
		f.Until = *req.Params.Until
	}
	list, next, err := s.cfg.Approvals.List(ctx, p, f)
	if err != nil {
		return nil, err
	}
	if len(list) > 0 {
		accessuse.Count(ctx)
	}
	out := gen.ApprovalPage{Items: make([]gen.Approval, 0, len(list))}
	out.Next, out.Complete = nextOf(next)
	for _, v := range list {
		a := s.genApprovalView(ctx, p, v)
		if v.SingleReason != "" {
			r := gen.ApprovalSingleReason(v.SingleReason)
			a.SingleReason = &r
		}
		out.Items = append(out.Items, a)
	}
	s.nameRequesters(ctx, p, approvalPointers(out.Items)...)
	return gen.ListApprovals200JSONResponse(out), nil
}

// GetApproval shows one approval as the caller may see it (View: the preview only to those who may decide).
func (s *Server) GetApproval(ctx context.Context, req gen.GetApprovalRequestObject) (gen.GetApprovalResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	v, err := s.cfg.Approvals.View(ctx, p, core.ApprovalID(req.Approval))
	if err != nil {
		return nil, err
	}
	out := s.genApprovalView(ctx, p, v)
	s.nameRequesters(ctx, p, &out)
	return gen.GetApproval200JSONResponse(out), nil
}

// CancelApproval withdraws the caller's own pending approval.
func (s *Server) CancelApproval(ctx context.Context, req gen.CancelApprovalRequestObject) (gen.CancelApprovalResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	a, err := s.cfg.Approvals.Cancel(ctx, p, core.ApprovalID(req.Approval), "cancelled by the requester")
	if err != nil {
		return nil, err
	}
	out := s.genApprovalFor(ctx, p, a, nil)
	s.nameRequesters(ctx, p, &out)
	return gen.CancelApproval200JSONResponse(out), nil
}

// clientApprovals returns the approval service's client part (35 Client approvals).
func (s *Server) clientApprovals() (core.ClientApprovalService, error) {
	if s.cfg.ClientApprovals == nil {
		return nil, kelso.New(problem.ClientApprovalDisabled, "")
	}
	return s.cfg.ClientApprovals, nil
}

// BuildClientApprovalStatement builds kelso's statement of one approval for a client app to sign a decision over
// (35 Client approvals).
func (s *Server) BuildClientApprovalStatement(ctx context.Context, req gen.BuildClientApprovalStatementRequestObject) (gen.BuildClientApprovalStatementResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	ca, err := s.clientApprovals()
	if err != nil {
		return nil, err
	}
	var st core.ClientStatement
	if req.Body != nil {
		service, ok := ca.(serviceClientStatements)
		if !ok {
			return nil, unavailable("service questions")
		}
		st, err = service.ServiceClientStatement(ctx, p, core.ApprovalID(req.Approval), serviceAnswers(req.Body.ServiceAnswers))
	} else {
		st, err = ca.ClientStatement(ctx, p, core.ApprovalID(req.Approval))
	}
	if err != nil {
		return nil, err
	}
	return gen.BuildClientApprovalStatement200JSONResponse{Approval: string(st.Approval),
		Statement: base64.RawURLEncoding.EncodeToString(st.Statement), StatementHash: base64.RawURLEncoding.EncodeToString(st.Hash[:]),
		Broker: string(st.Broker), ExpiresAt: st.ExpiresAt.UTC()}, nil
}

// DecideApprovalByClient records a client app's signed decision (35 Client approvals). An approval it approved
// executes as after a passkey approval.
func (s *Server) DecideApprovalByClient(ctx context.Context, req gen.DecideApprovalByClientRequestObject) (gen.DecideApprovalByClientResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	ca, err := s.clientApprovals()
	if err != nil {
		return nil, err
	}
	id := core.ApprovalID(req.Approval)
	a, err := ca.ClientDecide(ctx, p, id, b.Decision)
	if err != nil {
		return nil, err
	}
	if a.Status == core.ApprovalApproved || a.Kind == "service" && a.Status == core.ApprovalDenied {
		s.ExecuteApproved(ctx, p.Workspace, []core.ApprovalID{id})
	}
	return gen.DecideApprovalByClient200JSONResponse(s.genApprovalFor(ctx, p, a, nil)), nil
}

// BuildApprovalStatement builds the statement an approver signs with a passkey (06 Approval statement) and the
// WebAuthn request options whose challenge is the statement's.
func (s *Server) BuildApprovalStatement(ctx context.Context, req gen.BuildApprovalStatementRequestObject) (gen.BuildApprovalStatementResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	if s.cfg.RP.ID == "" {
		return nil, unavailable("passkey relying party")
	}
	idList := make([]core.ApprovalID, len(b.Approvals))
	for i, id := range b.Approvals {
		idList[i] = core.ApprovalID(id)
	}
	if ctx, err = requestedMethod(ctx, b.Method); err != nil {
		return nil, err
	}
	var st core.StatementToSign
	if b.ServiceAnswers != nil {
		if len(idList) != 1 {
			return nil, kelso.New(problem.InvalidInput, "a service question is prepared on its own")
		}
		service, ok := s.cfg.Approvals.(serviceStatements)
		if !ok {
			return nil, unavailable("service questions")
		}
		st, err = service.ServiceStatement(ctx, p, idList[0], serviceAnswers(*b.ServiceAnswers))
	} else {
		st, err = s.cfg.Approvals.Statement(ctx, p, idList)
	}
	if err != nil {
		return nil, err
	}
	pk, err := s.cfg.RP.RequestOptions(st.Challenge[:], nil, int(time.Until(st.ExpiresAt).Milliseconds()))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	opts, err := jsonObject(pk)
	if err != nil {
		return nil, err
	}
	fields, err := statementFields(st.Statement)
	if err != nil {
		return nil, err
	}
	s.statements.put(p.Workspace, st.ChallengeID, st.Statement, st.ExpiresAt, s.now())
	// The page begins an upstream sign-in for an upstream challenge, and asks for the passkey half (over these options)
	// once the provider confirmed a floor one.
	method := gen.ConfirmMethod(core.ConfirmPasskey)
	if st.Method != "" {
		method = gen.ConfirmMethod(st.Method)
	}
	out := gen.ApprovalStatement{Statement: b64s(st.Statement), Fields: fields, ChallengeId: st.ChallengeID, PublicKey: opts,
		Broker: string(st.Broker), ExpiresAt: st.ExpiresAt, Method: &method}
	if st.Floor {
		floor := true
		out.Floor = &floor
	}
	return gen.BuildApprovalStatement200JSONResponse(out), nil
}

// statementFields decodes a statement or batch for display, with the CDDL names and bytes as base64url.
func statementFields(raw []byte) (gen.JSONObject, error) {
	one := func(st evidence.Statement) gen.JSONObject {
		bh := map[string]string{}
		for k, v := range st.BH {
			bh[k] = b64s(v)
		}
		bind := st.Bind
		if bind == nil {
			bind = map[string]string{}
		}
		o := gen.JSONObject{"v": st.V, "ten": st.Wsp, "aid": st.Aid, "nonce": b64s(st.Nonce), "iat": st.Iat, "exp": st.Exp,
			"brk": st.Brk, "con": st.Con, "op": st.Op, "eff": st.Eff, "root": st.Root, "ch": b64s(st.Ch), "dh": b64s(st.DH),
			"bind": bind, "n": st.N, "dec": st.Dec}
		if len(st.RH) > 0 {
			o["rh"] = b64s(st.RH)
		}
		if len(bh) > 0 {
			o["bh"] = bh
		}
		return o
	}
	if st, err := evidence.DecodeStatement(raw); err == nil {
		return one(st), nil
	}
	bt, err := evidence.DecodeBatch(raw)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	items := make([]gen.JSONObject, len(bt.Items))
	for i, st := range bt.Items {
		items[i] = one(st)
	}
	return gen.JSONObject{"v": bt.V, "items": items}, nil
}

// evidenceOf converts the browser's AuthenticationResponseJSON over a statement into the dCBOR evidence the
// approval service verifies (06: evidence = {st, ?i, who, cred, wa: {ad, cdj, sig}}). The statement is the one
// this gateway built for the challenge; who is the caller's user (the service checks it is the credential's).
func (s *Server) evidenceOf(p core.Principal, challengeID string, credential gen.JSONObject) ([]byte, error) {
	st, ok := s.statements.get(p.Workspace, challengeID, s.now())
	if !ok {
		return nil, kelso.New(problem.ApprovalClosed, "statement challenge used or expired")
	}
	raw, err := rawObject(credential)
	if err != nil {
		return nil, err
	}
	a, err := webauthn.ParseAssertion(raw)
	if err != nil {
		return nil, kelso.New(problem.InvalidInput, "credential")
	}
	ev := evidence.Evidence{ST: st, Who: string(p.Chain.Root()), Cred: a.CredentialID,
		WA: evidence.Assertion{AD: a.AuthenticatorData, CDJ: a.ClientDataJSON, Sig: a.Signature}}
	b, err := ev.Encode()
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return b, nil
}

// decide runs a decision and, for every approval it made approved, starts the approved call.
func (s *Server) decide(ctx context.Context, p core.Principal, in core.DecisionInput, credential *gen.JSONObject) (core.Approval, error) {
	confirmed := in.Verdict != "deny"
	if confirmed {
		if credential == nil || in.ChallengeID == "" {
			return core.Approval{}, kelso.New(problem.InvalidInput, "credential and challenge_id are required to approve or answer")
		}
		ev, err := s.evidenceOf(p, in.ChallengeID, *credential)
		if err != nil {
			return core.Approval{}, err
		}
		in.Evidence = ev
	}
	a, err := s.cfg.Approvals.Decide(ctx, p, in)
	if err != nil {
		return core.Approval{}, err
	}
	if confirmed {
		s.statements.drop(p.Workspace, in.ChallengeID)
	}
	return a, nil
}

// ExecuteApproved starts every approval of ids that is now approved, detached from the request: the API's own
// decisions, and those the confirmations service makes outside it (confirm.Service.WireExecutor).
func (s *Server) ExecuteApproved(ctx context.Context, wsp core.WorkspaceID, ids []core.ApprovalID) {
	bg := context.WithoutCancel(ctx)
	for _, id := range ids {
		gctx, cancel := audit.Outlive(ctx)
		a, err := s.cfg.Approvals.Get(gctx, wsp, id)
		cancel()
		if err != nil || a.Status != core.ApprovalApproved && (a.Kind != "service" || a.Status != core.ApprovalDenied) {
			continue
		}
		s.cfg.Executor(func() {
			// The executor runs outside any handler: a panic here must fail this call, not the process. The
			// approval stays executing until this gateway ends, and then becomes unknown (approvals.Recover).
			defer func() {
				if v := recover(); v != nil {
					s.cfg.Log.ErrorContext(bg, "approved call panicked", "approval", string(id), "type", fmt.Sprintf("%T", v))
				}
			}()
			if _, err := s.cfg.Pipeline.ExecuteApproved(bg, wsp, id); err != nil && kelso.CodeOf(err) == problem.Internal {
				s.cfg.Log.ErrorContext(bg, "approved call", "approval", string(id), "err", err)
			}
		})
	}
}

func decisionInput(ids []core.ApprovalID, verdict string, challenge, comment *string, opened *bool, ms *int) core.DecisionInput {
	in := core.DecisionInput{IDs: ids, Verdict: verdict, ChallengeID: str(challenge), Comment: str(comment)}
	if opened != nil {
		in.PreviewSeen = *opened
	}
	if ms != nil {
		in.PreviewMS = *ms
	}
	return in
}

// DecideApproval approves (with passkey evidence) or denies one approval; an approval that reaches its quorum runs.
func (s *Server) DecideApproval(ctx context.Context, req gen.DecideApprovalRequestObject) (gen.DecideApprovalResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	id := core.ApprovalID(req.Approval)
	in := decisionInput([]core.ApprovalID{id}, string(b.Verdict), b.ChallengeId, b.Comment, b.PreviewOpened, b.PreviewMs)
	a, err := s.decide(ctx, p, in, b.Credential)
	if err != nil {
		return nil, err
	}
	if a.Status == core.ApprovalApproved || a.Kind == "service" && a.Status == core.ApprovalDenied {
		s.ExecuteApproved(ctx, p.Workspace, []core.ApprovalID{id})
	}
	out := s.genApprovalFor(ctx, p, a, nil)
	s.nameRequesters(ctx, p, &out)
	return gen.DecideApproval200JSONResponse(out), nil
}

// DecideApprovalBatch decides several approvals with one passkey touch (untainted sessions only).
func (s *Server) DecideApprovalBatch(ctx context.Context, req gen.DecideApprovalBatchRequestObject) (gen.DecideApprovalBatchResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	idList := make([]core.ApprovalID, len(b.Approvals))
	for i, id := range b.Approvals {
		idList[i] = core.ApprovalID(id)
	}
	in := decisionInput(idList, string(b.Verdict), b.ChallengeId, b.Comment, b.PreviewOpened, b.PreviewMs)
	if _, err := s.decide(ctx, p, in, b.Credential); err != nil {
		return nil, err
	}
	s.ExecuteApproved(ctx, p.Workspace, idList)
	out := gen.ApprovalPage{Complete: true, Items: make([]gen.Approval, 0, len(idList))}
	for _, id := range idList {
		v, err := s.cfg.Approvals.View(ctx, p, id)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, s.genApprovalView(ctx, p, v))
	}
	s.nameRequesters(ctx, p, approvalPointers(out.Items)...)
	return gen.DecideApprovalBatch200JSONResponse(out), nil
}

// WaitApproval long-polls an approval. Once the approved call has run, the response to the principal that made the
// call carries its result (or its problem) once.
func (s *Server) WaitApproval(ctx context.Context, req gen.WaitApprovalRequestObject) (gen.WaitApprovalResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	timeout := 30 * time.Second
	if t := req.Params.Timeout; t != nil {
		if *t < 0 {
			return nil, kelso.New(problem.InvalidInput, "timeout")
		}
		timeout = min(time.Duration(*t)*time.Second, MaxWait)
	}
	id := core.ApprovalID(req.Approval)
	var result bool // of the preparation that went out, the last one
	out, err := pipeline.AnswerWait(ctx, s.cfg.Approvals, s.cfg.Results, p, id, timeout,
		func(ctx context.Context, w pipeline.Waited) (gen.ApprovalWait, error) {
			result = w.HasResult
			return s.waited(ctx, w)
		})
	if err != nil {
		return nil, err
	}
	if result {
		accessuse.Count(ctx)
	}
	return gen.WaitApproval200JSONResponse(out), nil
}

// waited prepares the answer to a wait (pipeline.AnswerWait). The op output belongs to the principal that made the call and
// the user it acts for (pipeline Results.Look): a decider (or the web inbox of the chain's root) waiting on the same approval
// sees its status only. An internal op's result (a released value) goes only to the session the release raised, once.
func (s *Server) waited(ctx context.Context, w pipeline.Waited) (gen.ApprovalWait, error) {
	out := gen.ApprovalWait{Approval: genApproval(boundFor(w.Principal, s.withPolicyNames(ctx, w.Approval), func() bool { return w.Decides }), nil)}
	s.nameRequesters(ctx, w.Principal, &out.Approval)
	switch in := w.Response.Internal; {
	case !w.HasResult:
	case w.Err != nil:
		pr := problemOf(w.Err)
		out.Problem = &pr
	case in != nil:
		ir := gen.InternalResult{Op: in.Op}
		// Any JSON value passes as it is; one that isn't JSON fails visibly.
		switch {
		case len(in.Result) == 0 || string(in.Result) == "null":
		case json.Valid(in.Result):
			ir.Result = json.RawMessage(in.Result)
		default:
			return gen.ApprovalWait{}, kelso.New(problem.Internal, "internal op result is not JSON")
		}
		out.Internal = &ir
	default:
		cr, err := callResult(w.Response)
		if err != nil {
			return gen.ApprovalWait{}, err
		}
		out.Result = &cr
	}
	return out, nil
}

// statementCache keeps the statements this gateway built until they are used or expire: the browser's assertion
// carries only the challenge, and the evidence must carry the exact statement bytes.
type statementCache struct {
	mu sync.Mutex
	m  map[stmtKey]stmtEntry
}

type stmtKey struct {
	wsp core.WorkspaceID
	id  string
}

type stmtEntry struct {
	st  []byte
	exp time.Time
}

// maxStatements bounds the cache; statements live at most 10 minutes.
const maxStatements = 10000

func (c *statementCache) put(wsp core.WorkspaceID, id string, st []byte, exp, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[stmtKey]stmtEntry{}
	}
	if len(c.m) >= maxStatements {
		for k, e := range c.m {
			if !now.Before(e.exp) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= maxStatements {
			return // full of live statements: the approver gets approval_closed and builds a new one
		}
	}
	c.m[stmtKey{wsp, id}] = stmtEntry{st: st, exp: exp}
}

func (c *statementCache) get(wsp core.WorkspaceID, id string, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[stmtKey{wsp, id}]
	if !ok || !now.Before(e.exp) {
		delete(c.m, stmtKey{wsp, id})
		return nil, false
	}
	return e.st, true
}

func (c *statementCache) drop(wsp core.WorkspaceID, id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, stmtKey{wsp, id})
}
