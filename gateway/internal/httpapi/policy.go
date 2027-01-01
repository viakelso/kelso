package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// Describer builds the descriptor of a call without sending anything (the op runtime's Describe).
type Describer interface {
	Describe(ctx context.Context, p core.Principal, def core.OpDef, op kit.AnyOp, input json.RawMessage) (core.Descriptor, string, error)
}

func genPolicyVersion(v core.PolicyVersion) (gen.PolicyVersion, error) {
	out := gen.PolicyVersion{Version: v.Version, Hash: b64s(v.Hash[:]), Author: string(v.Author), CreatedAt: v.CreatedAt,
		Active: v.Active, Widening: v.Widening, Source: nonEmpty(v.Source)}
	if len(v.Warnings) > 0 {
		w := slices.Clone(v.Warnings)
		out.Warnings = &w
	}
	if len(v.WideningReasons) > 0 {
		r := slices.Clone(v.WideningReasons)
		out.WideningReasons = &r
	}
	if len(v.KeepsSettings) > 0 {
		k := slices.Clone(v.KeepsSettings)
		out.KeepsSettings = &k
	}
	if r := v.PersonalRefusal; r != nil {
		out.PersonalRefusal = &gen.PersonalRefusal{Reasons: r.Reasons, TrustShared: r.TrustShared}
	}
	if len(v.Lint) > 0 {
		l, err := into[[]gen.PolicyLint](v.Lint)
		if err != nil {
			return gen.PolicyVersion{}, err
		}
		out.Lint = &l
	}
	if v.LintOmitted > 0 {
		n := v.LintOmitted
		out.LintOmitted = &n
	}
	if len(v.Document) > 0 {
		d, err := jsonObject(v.Document)
		if err != nil {
			return gen.PolicyVersion{}, err
		}
		out.Document = &d
	}
	return out, nil
}

// policyVersion is v with the names of connections where a person reads why it widens.
func (s *Server) policyVersion(ctx context.Context, v core.PolicyVersion) (gen.PolicyVersion, error) {
	v.WideningReasons, v.Warnings = s.showNames(ctx, v.WideningReasons), s.showNames(ctx, v.Warnings)
	v.Lint = s.lintNames(ctx, v.Lint)
	if v.PersonalRefusal != nil {
		r := *v.PersonalRefusal
		r.Reasons = s.showNames(ctx, r.Reasons)
		v.PersonalRefusal = &r
	}
	return genPolicyVersion(v)
}

func (s *Server) explanation(ctx context.Context, ex core.Explanation) gen.Explanation {
	ex.Decision.Reasons = s.showNames(ctx, ex.Decision.Reasons)
	return genExplanation(ex)
}

// showNames is lines, which name connections by id, for a person to read.
func (s *Server) showNames(ctx context.Context, lines []string) []string {
	if s.cfg.Names == nil {
		return lines
	}
	return s.cfg.Names.ShowNames(ctx, s.cfg.Workspace, lines)
}

// lintNames is lint for a person to read.
func (s *Server) lintNames(ctx context.Context, lint []core.PolicyLint) []core.PolicyLint {
	texts := make([]string, 0, 2*len(lint))
	for _, l := range lint {
		texts = append(texts, l.Path, l.Message)
	}
	texts = s.showNames(ctx, texts)
	lint = slices.Clone(lint)
	for i := range lint {
		lint[i].Path, lint[i].Message = texts[2*i], texts[2*i+1]
	}
	return lint
}

// policyApproval is a held policy change with the names of connections in what it loosens.
func (s *Server) policyApproval(ctx context.Context, a core.Approval) gen.Approval {
	return genApproval(s.withPolicyNames(ctx, a), nil)
}

// withPolicyNames names the connections in the text of a held policy change. The text of any other approval is what a
// call sends, which stays as it is.
func (s *Server) withPolicyNames(ctx context.Context, a core.Approval) core.Approval {
	if a.Op == core.OpPolicyActivate {
		a.Preview.Text = s.showNames(ctx, []string{a.Preview.Text})[0]
	}
	return a
}

// namedRefusal is err with the names of connections where it says what a policy change loosens. A refusal of a name that
// leads to several connections lists their ids, and keeps them.
func (s *Server) namedRefusal(ctx context.Context, err error) error {
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.StepUpRequired && ke.Code != problem.PersonalConnection {
		return err
	}
	named := *ke
	named.Detail = s.showNames(ctx, []string{ke.Detail})[0]
	return &named
}

// sourceWithNames replaces v's source by the one with names, when names asks for it.
func (s *Server) sourceWithNames(ctx context.Context, v *core.PolicyVersion, names *gen.PolicyNamesQuery) (err error) {
	if names == nil || !*names {
		return nil
	}
	if s.cfg.Names == nil {
		return unavailable("names")
	}
	v.Source, err = s.cfg.Names.SourceWithNames(ctx, s.cfg.Workspace, v.Source)
	return err
}

// ListPolicyVersions lists the stored policy versions, newest first.
func (s *Server) ListPolicyVersions(ctx context.Context, req gen.ListPolicyVersionsRequestObject) (gen.ListPolicyVersionsResponseObject, error) {
	limit := 0
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	pg, err := s.cfg.PolicyStore.List(ctx, s.cfg.Workspace, limit, str(req.Params.Cursor))
	if err != nil {
		return nil, err
	}
	out := gen.PolicyVersionPage{Items: make([]gen.PolicyVersion, 0, len(pg.Items))}
	out.Next, out.Complete = nextOf(pg.Next)
	for _, v := range pg.Items {
		g, err := s.policyVersion(ctx, v)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, g)
	}
	return gen.ListPolicyVersions200JSONResponse(out), nil
}

// CreatePolicyVersion stores a new version (not active until activated).
func (s *Server) CreatePolicyVersion(ctx context.Context, req gen.CreatePolicyVersionRequestObject) (gen.CreatePolicyVersionResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	v, err := s.cfg.PolicyStore.Create(ctx, s.cfg.Workspace, p.ID, b.Source)
	if err != nil {
		return nil, err
	}
	g, err := s.policyVersion(ctx, v)
	return gen.CreatePolicyVersion201JSONResponse(g), err
}

// GetActivePolicy returns the active version with its ETag (the If-Match of an activation).
func (s *Server) GetActivePolicy(ctx context.Context, req gen.GetActivePolicyRequestObject) (gen.GetActivePolicyResponseObject, error) {
	v, err := s.cfg.PolicyStore.Active(ctx, s.cfg.Workspace)
	if err != nil {
		return nil, err
	}
	if err := s.sourceWithNames(ctx, &v, req.Params.Names); err != nil {
		return nil, err
	}
	g, err := s.policyVersion(ctx, v)
	if err != nil {
		return nil, err
	}
	return gen.GetActivePolicy200JSONResponse{Body: g, Headers: gen.GetActivePolicy200ResponseHeaders{ETag: nonEmpty(v.ETag)}}, nil
}

// GetPolicyVersion returns one version.
func (s *Server) GetPolicyVersion(ctx context.Context, req gen.GetPolicyVersionRequestObject) (gen.GetPolicyVersionResponseObject, error) {
	v, err := s.cfg.PolicyStore.Get(ctx, s.cfg.Workspace, req.Version)
	if err != nil {
		return nil, err
	}
	if err := s.sourceWithNames(ctx, &v, req.Params.Names); err != nil {
		return nil, err
	}
	g, err := s.policyVersion(ctx, v)
	return gen.GetPolicyVersion200JSONResponse(g), err
}

// ActivatePolicyVersion activates a version. A step-up, when sent, is verified here against this request; the
// store refuses a widening activation without one (step_up_required).
func (s *Server) ActivatePolicyVersion(ctx context.Context, req gen.ActivatePolicyVersionRequestObject) (gen.ActivatePolicyVersionResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	ctx, stepped, err := s.stepUpGiven(ctx, p, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	v, err := s.cfg.PolicyStore.Activate(ctx, s.cfg.Workspace, req.Version, p.ID, str(req.Params.IfMatch), stepped)
	if a, ok := heldApproval(err); ok { // the two-person rule
		return gen.ActivatePolicyVersion202JSONResponse(s.policyApproval(ctx, a)), nil
	}
	if err != nil {
		return nil, s.namedRefusal(ctx, err)
	}
	g, err := s.policyVersion(ctx, v)
	return gen.ActivatePolicyVersion200JSONResponse(g), err
}

// ExplainPolicy explains the decision for a call by the caller, under the active policy or a draft.
func (s *Server) ExplainPolicy(ctx context.Context, req gen.ExplainPolicyRequestObject) (gen.ExplainPolicyResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	if b.As != nil && *b.As != "" && *b.As != string(p.ID) {
		return nil, kelso.New(problem.InvalidInput, "as: explaining for another principal is not supported")
	}
	if s.cfg.Describer == nil {
		return nil, unavailable("explain")
	}
	opID, ver, err := catalog.ParseOpRef(b.Op)
	if err != nil {
		return nil, err
	}
	def, op, err := s.cfg.Catalog.Resolve(ctx, p, b.Connection, opID, ver)
	if err != nil {
		return nil, err
	}
	input := json.RawMessage(`{}`)
	if b.Input != nil {
		if input, err = rawObject(*b.Input); err != nil {
			return nil, err
		}
	}
	desc, _, err := s.cfg.Describer.Describe(ctx, p, def, op, input)
	if err != nil {
		return nil, err
	}
	if b.Principal != nil {
		// A what-if caller reveals how the policy treats others, so it needs admin:policy, like `as`.
		if !p.HasScope(core.ScopeAdminPolicy) {
			return nil, kelso.New(problem.InsufficientScope, core.ScopeAdminPolicy)
		}
		if desc.Principal, err = whatIf(desc.Principal, *b.Principal); err != nil {
			return nil, err
		}
	}
	dc := core.DecisionContext{DryRun: true}
	if b.Source != nil {
		source := *b.Source
		// Which names exist is for those who may read the policy; anyone else writes ids.
		if s.cfg.Names != nil && p.HasScope(core.ScopeAdminPolicy) {
			if source, err = s.cfg.Names.SourceWithIDs(ctx, s.cfg.Workspace, source); err != nil {
				return nil, err
			}
		}
		if dc.Draft, err = json.Marshal(source); err != nil {
			return nil, kelso.New(problem.InvalidInput, "source")
		}
	}
	ex, err := s.cfg.Policy.Explain(ctx, desc, dc)
	if err != nil {
		return nil, err
	}
	return gen.ExplainPolicy200JSONResponse(s.explanation(ctx, ex)), nil
}

// whatIf replaces the descriptor principal's kind, level, app and roles with those given (ExplainPrincipal). The
// caller's id, chain and session stay: they describe who asked, and the call was described as theirs. Only as an agent of the
// workspace, which is nobody's, are the id and the chain its own.
func whatIf(p core.Principal, w gen.ExplainPrincipal) (core.Principal, error) {
	if w.Of != nil {
		if *w.Of != gen.ExplainPrincipalOfWorkspace {
			return p, kelso.New(problem.InvalidInput, "principal.of: workspace")
		}
		if w.Kind != nil && *w.Kind != gen.ExplainPrincipalKindAgent || w.App != nil && *w.App != "" || w.Roles != nil && len(*w.Roles) > 0 ||
			w.Level != nil && core.Level(*w.Level) != core.LevelStandard {
			return p, kelso.New(problem.InvalidInput, "principal.of: an agent of the workspace has kind agent, level standard, no role and no app")
		}
		// It is the root of its own chain, and none that exists: a rule about one agent's id doesn't match.
		p.ID, p.Kind = core.PrincipalID(ids.New(ids.PrefixAgent)), ids.KindAgent
		p.Chain, p.Roles, p.App, p.Level = core.Chain{IDs: []core.PrincipalID{p.ID}}, nil, "", core.LevelStandard
	}
	if w.Kind != nil {
		switch k := ids.PrincipalKind(*w.Kind); k {
		case ids.KindUser, ids.KindAgent, ids.KindDevice, ids.KindService:
			p.Kind = k
		default:
			return p, kelso.New(problem.InvalidInput, "principal.kind: user, agent, device or service")
		}
	}
	if w.Level != nil {
		switch l := core.Level(*w.Level); l {
		case core.LevelStandard, core.LevelReviewer, core.LevelTop:
			p.Level = l
		default:
			return p, kelso.New(problem.InvalidInput, "principal.level: standard, reviewer or top")
		}
	}
	if w.App != nil {
		if *w.App != "" && ids.Check(ids.PrefixApp, *w.App) != nil {
			return p, kelso.New(problem.InvalidInput, "principal.app: an app id (app_...), never a name")
		}
		p.App = *w.App
	}
	if w.Roles != nil {
		if len(*w.Roles) > 16 {
			return p, kelso.New(problem.InvalidInput, "principal.roles: at most 16")
		}
		p.Roles = slices.Clone(*w.Roles)
	}
	return p, nil
}

// maxCoverageOps bounds one coverage answer (a connector has a few hundred ops at most).
const maxCoverageOps = 500

// PolicyCoverage lists which rules can match each explicit op (or every op, with all) of a connection, under the
// active version or a draft, before any caller or argument is known.
func (s *Server) PolicyCoverage(ctx context.Context, req gen.PolicyCoverageRequestObject) (gen.PolicyCoverageResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	if b.Connection == "" || len(b.Connection) > 200 {
		return nil, kelso.New(problem.InvalidInput, "connection")
	}
	defs, err := s.cfg.Catalog.Ops(ctx, p)
	if err != nil {
		return nil, err
	}
	all := b.All != nil && *b.All
	var con *core.ConnectionRef
	var ops []core.OpRef
	titles := map[string]string{}
	index := map[string]int{}
	for _, d := range defs {
		if d.Connection.Label != b.Connection && string(d.Connection.ID) != b.Connection {
			continue
		}
		if con == nil {
			c := d.Connection
			con = &c
		}
		// Ops come in id and version order: the newest version of each op is the one a call without a version runs.
		if !all && !d.Op.Explicit {
			continue
		}
		if i, seen := index[d.Op.ID]; seen {
			ops[i] = d.Op
		} else {
			index[d.Op.ID] = len(ops)
			ops = append(ops, d.Op)
		}
		titles[d.Op.ID] = d.Title
	}
	if con == nil {
		return nil, kelso.New(problem.NotFound, "connection: no active connection with this id or label that you can see")
	}
	if len(ops) > maxCoverageOps {
		ops = ops[:maxCoverageOps]
	}
	cov, err := s.cfg.PolicyStore.Coverage(ctx, p.Workspace, str(b.Source), *con, ops)
	if err != nil {
		return nil, err
	}
	type item struct {
		core.OpCoverage
		Title    string `json:"title"`
		Explicit bool   `json:"explicit"`
	}
	items := make([]item, len(cov))
	for i, c := range cov {
		items[i] = item{OpCoverage: c, Title: titles[c.Op], Explicit: ops[i].Explicit}
	}
	out, err := into[gen.PolicyCoverage](map[string]any{"connection": con.Label, "items": items})
	if err != nil {
		return nil, err
	}
	return gen.PolicyCoverage200JSONResponse(out), nil
}

func optList(l []string) *[]string {
	if len(l) == 0 {
		return nil
	}
	return &l
}

func genExplanation(ex core.Explanation) gen.Explanation {
	out := gen.Explanation{Outcome: gen.ExplanationOutcome(ex.Decision.Outcome), Rules: ex.Decision.Rules,
		Reasons: optList(ex.Decision.Reasons), Unmatched: nonEmpty(ex.Unmatched), Floor: optList(ex.Floor),
		Taint: optList(ex.Taint), Hard: optList(ex.Hard), DecidedAs: optList(ex.Decision.DecidedAs)}
	if out.Rules == nil {
		out.Rules = []string{}
	}
	if ex.Decision.Outcome == core.OutcomeAsk || ex.Decision.Outcome == core.OutcomeAskJudge {
		if a, err := into[gen.JSONObject](ex.Decision.Approvers); err == nil {
			out.Approvers = &a
		}
	}
	out.Matched = make([]struct {
		Id      string  `json:"id"`
		Outcome string  `json:"outcome"`
		Reason  *string `json:"reason,omitempty"`
		When    *string `json:"when,omitempty"`
	}, len(ex.Matched))
	for i, m := range ex.Matched {
		out.Matched[i].Id, out.Matched[i].Outcome = m.ID, string(m.Outcome)
		out.Matched[i].Reason, out.Matched[i].When = nonEmpty(m.Reason), nonEmpty(m.When)
	}
	if len(ex.Content) > 0 {
		cs := make([]gen.ContentExplanation, len(ex.Content))
		for i, c := range ex.Content {
			cs[i] = gen.ContentExplanation{Kind: gen.ContentExplanationKind(c.Kind), Action: gen.ContentExplanationAction(c.Action),
				Name: nonEmpty(c.Name), Classes: optList(c.Classes)}
			if c.Unit != "" {
				u := gen.ContentExplanationUnit(c.Unit)
				cs[i].Unit = &u
			}
		}
		out.Content = &cs
	}
	return out
}

// TestPolicy replays recent decisions (and optional fixtures) against a draft.
func (s *Server) TestPolicy(ctx context.Context, req gen.TestPolicyRequestObject) (gen.TestPolicyResponseObject, error) {
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	tr := core.PolicyTestRequest{Source: b.Source, Fixtures: str(b.Fixtures)}
	if b.Since != nil {
		d, err := time.ParseDuration(*b.Since)
		if err != nil || d <= 0 {
			return nil, kelso.New(problem.InvalidInput, "since")
		}
		tr.Since = d
	}
	res, err := s.cfg.PolicyStore.Test(ctx, s.cfg.Workspace, tr)
	if err != nil {
		return nil, err
	}
	res.Lint = s.lintNames(ctx, res.Lint)
	out, err := into[gen.PolicyTestResult](res)
	if err != nil {
		return nil, err
	}
	if out.Changed == nil {
		out.Changed = make([]struct {
			After      string    `json:"after"`
			Before     string    `json:"before"`
			Connection *string   `json:"connection,omitempty"`
			Op         *string   `json:"op,omitempty"`
			Rules      *[]string `json:"rules,omitempty"`
			Seq        int       `json:"seq"`
		}, 0)
	}
	return gen.TestPolicy200JSONResponse(out), nil
}

// CheckPolicy checks a draft without storing it: the first problem with its line, or the lint findings and the
// results of the fixtures sent with it.
func (s *Server) CheckPolicy(ctx context.Context, req gen.CheckPolicyRequestObject) (gen.CheckPolicyResponseObject, error) {
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	c, err := s.cfg.PolicyStore.Check(ctx, s.cfg.Workspace, b.Source, str(b.Fixtures))
	if err != nil {
		return nil, err
	}
	c.Lint = s.lintNames(ctx, c.Lint)
	out, err := into[gen.PolicyCheck](c)
	if err != nil {
		return nil, err
	}
	if out.Lint == nil {
		out.Lint = []gen.PolicyLint{}
	}
	return gen.CheckPolicy200JSONResponse(out), nil
}

// DraftPolicyRule adds a structured rule to a draft and returns the new draft; nothing is stored.
func (s *Server) DraftPolicyRule(ctx context.Context, req gen.DraftPolicyRuleRequestObject) (gen.DraftPolicyRuleResponseObject, error) {
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	if !b.Kind.Valid() {
		return nil, kelso.New(problem.InvalidInput, "kind")
	}
	d, err := s.cfg.PolicyStore.DraftRule(ctx, s.cfg.Workspace, core.PolicyRuleDraft{Source: str(b.Source), Connection: str(b.Connection),
		Kind: string(b.Kind), Op: str(b.Op), App: core.AppID(str(b.App))})
	if err != nil {
		return nil, err
	}
	d.Lint = s.lintNames(ctx, d.Lint)
	out, err := into[gen.PolicyDraft](d)
	if err != nil {
		return nil, err
	}
	if out.Lint == nil {
		out.Lint = []gen.PolicyLint{}
	}
	return gen.DraftPolicyRule200JSONResponse(out), nil
}
