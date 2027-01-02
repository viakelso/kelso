package approvals

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
)

// recordContext is the approvals.context column: what the approver sees about the request's situation and what
// eligibility needs about the connection. No values of the request.
type recordContext struct {
	ActingUser       *core.ActingUser `json:"acting_user,omitempty"`
	ServiceChild     core.ApprovalID  `json:"service_child,omitempty"`
	ServiceQuestion  bool             `json:"service_question,omitempty"`
	ServiceBrokerRun int64            `json:"service_broker_run,omitempty"`
	Taint            core.Taint       `json:"taint"`
	ConfMax          string           `json:"conf_max,omitempty"`
	Floor            bool             `json:"floor,omitempty"`
	ConnectionLabel  string           `json:"connection_label,omitempty"`
	// Tool is the vendor MCP tool an mcp.tool call uses, in its server's words.
	Tool            string      `json:"tool,omitempty"`
	ConnectionOwner core.UserID `json:"connection_owner,omitempty"`
	Wire            string      `json:"wire,omitempty"`
	// WebSession is the web session of a requester without a token family (a user in the web UI): the re-decision
	// at claim checks it is still live, as CheckLineage does for a family.
	WebSession string `json:"web_session,omitempty"`
	// App is the registered app the requester's chain acts through (ADR-0031), when there is one.
	App core.AppID `json:"app,omitempty"`
	// Access is the access the request was made with: every entry of the approval names it, also after it ended.
	Access core.FamilyID `json:"access,omitempty"`
	// Joiners are the requester chains of identical calls that joined this approval from another leaf (08 rule 4),
	// at most the workspace's joiners_per_approval: they see and wait on it and get its events, as its requester does.
	Joiners [][]core.PrincipalID `json:"joiners,omitempty"`
	// File is a held download's file block (file_card.go).
	File *fileCard `json:"file,omitempty"`
	// NoBatch: the policy marked the call to be approved alone (the taint gate, core.Decision.NoBatch).
	NoBatch bool `json:"no_batch,omitempty"`
	// Categories are the call's action categories (core.Decision.Categories); Service is the connector, or the MCP
	// server of a tier-2 tool, for the inbox's group (30 Approving in bulk).
	Categories []string `json:"categories,omitempty"`
	Service    string   `json:"service,omitempty"`
	// DecidedAs are the ops the call's op covers whose rules asked (core.Decision.DecidedAs).
	DecidedAs []string `json:"decided_as,omitempty"`
	// Locks are the lock keys the call holds while approved or executing (manifest locks, HoldRequest.Locks):
	// LockHolder finds it by them.
	Locks []string `json:"locks,omitempty"`
	// Rule is the approver spec the rule asked for, before the resolver named its users: the leave procedure resolves
	// it again (ReassignFor). Absent without a resolver.
	Rule *core.ApproverSpec `json:"rule,omitempty"`
	// TwoPerson marks a change held under the two-person rule (Config.RuleOps): its approvers are fixed when it is
	// held, and the requester's own user never decides it.
	TwoPerson bool `json:"two_person,omitempty"`
	// LongRead: the approval covers the pages after its own (longread.go), until ReadEnded.
	LongRead  bool `json:"long_read,omitempty"`
	ReadEnded bool `json:"read_ended,omitempty"`
	// ReadAccount is the connection's core.ConnectionRef.AccountKey when a long read was held.
	ReadAccount string `json:"read_account,omitempty"`
	// Origin is what the preview's content came by (HoldRequest.Origin).
	Origin *core.Origin `json:"origin,omitempty"`
	// Use is what the call will use. It is nil for an op of kelso's own, and for an approval from before it was kept: what the
	// call of that one needs isn't known, and only the broker decides it.
	Use *core.SlotUse `json:"use,omitempty"`
}

// record is a decoded approvals row.
type record struct {
	row  store.Approval
	ctx  recordContext
	spec core.ApproverSpec
	bind map[string]string
	bh   map[string][32]byte
}

func decodeRecord(r store.Approval) (record, error) {
	rec := record{row: r}
	if err := unmarshalJSON(r.Context, &rec.ctx); err != nil {
		return rec, err
	}
	if err := unmarshalJSON(r.Approvers, &rec.spec); err != nil {
		return rec, err
	}
	if err := unmarshalJSON(r.Bind, &rec.bind); err != nil {
		return rec, err
	}
	var bh map[string][]byte
	if err := unmarshalJSON(r.Bh, &bh); err != nil {
		return rec, err
	}
	for k, v := range bh {
		if len(v) != 32 {
			return rec, errBadRecord
		}
		if rec.bh == nil {
			rec.bh = map[string][32]byte{}
		}
		rec.bh[k] = [32]byte(v)
	}
	if rec.bind == nil {
		rec.bind = map[string]string{}
	}
	return rec, nil
}

func unmarshalJSON(b []byte, v any) error {
	if len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, v)
}

// logged is f, the members of an entry about r, with the access of the request.
func (r record) logged(f map[string]any) map[string]any {
	if r.ctx.ActingUser != nil {
		f["acting_user"] = r.ctx.ActingUser
	}
	audit.AddAccess(f, r.ctx.Access)
	audit.AddOrigin(f, r.origin())
	return f
}

func (r record) id() core.ApprovalID           { return core.ApprovalID(r.row.ID) }
func (r record) workspace() core.WorkspaceID   { return core.WorkspaceID(r.row.WorkspaceID) }
func (r record) status() core.ApprovalStatus   { return core.ApprovalStatus(r.row.Status) }
func (r record) connection() core.ConnectionID { return core.ConnectionID(deref(r.row.ConnectionID)) }

// origin is what the approval's content came by. One from before that was kept says by its connection and its requester.
func (r record) origin() core.Origin {
	switch {
	case r.ctx.Origin != nil:
		return *r.ctx.Origin
	case r.connection() == "": // a change held for the workspace
		return core.OfNoService()
	}
	return core.CameBy(r.connection(), r.consumer())
}

// consumer is the requester's Principal.Consumer. What only the keeper's principal has isn't held.
func (r record) consumer() string {
	return core.Principal{App: string(r.ctx.App), WebSession: r.ctx.WebSession, Family: core.FamilyID(r.row.FamilyID)}.Consumer()
}

func (r record) target() string { return core.ApprovalTarget(r.workspace(), r.connection()) }

// deref is a nullable column's value, empty for NULL (a change held for the workspace names no connection).
func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (r record) chain() core.Chain {
	c := core.Chain{IDs: make([]core.PrincipalID, len(r.row.Chain))}
	for i, x := range r.row.Chain {
		c.IDs[i] = core.PrincipalID(x)
	}
	if len(r.row.ChainHash) == 32 {
		c.Hash = [32]byte(r.row.ChainHash)
	}
	return c
}

// subject is the approval as eligibility sees it.
func (r record) subject() Subject {
	return Subject{
		Workspace: r.workspace(), Requester: r.chain(), Connection: r.connection(), Needs: r.needs(),
		Owner: r.ctx.ConnectionOwner, Op: r.row.Op, Spec: r.spec, Floor: r.ctx.Floor || r.spec.HumanOnly,
		App: r.ctx.App, Joiners: r.joiners(),
	}
}

// needs are the action categories that the approval's caller needs on its connection.
func (r record) needs() []string {
	op, _, _ := strings.Cut(r.row.Op, "@")
	return core.LimitCategories(&core.Descriptor{Action: core.Action(r.row.Action), Op: &core.OpRef{ID: op}}, r.ctx.Categories)
}

func (r record) joiners() []core.Chain {
	out := make([]core.Chain, 0, len(r.ctx.Joiners))
	for _, j := range r.ctx.Joiners {
		out = append(out, core.Chain{IDs: j})
	}
	return out
}

// joinedBy reports whether chain is the approval's requester chain or one that already joined it.
func (r record) joinedBy(chain core.Chain) bool {
	if slices.Equal(r.chain().IDs, chain.IDs) {
		return true
	}
	return slices.ContainsFunc(r.ctx.Joiners, func(j []core.PrincipalID) bool { return slices.Equal(j, chain.IDs) })
}

// audience is who receives the approval's system events: the user's own subscriptions, the app that made the
// request (an app's of the same user never) and the agents in the requester's chain or in a chain that joined it
// (08 An app's request, rule 4).
func (r record) audience() core.Audience {
	ids := slices.Clone(r.chain().IDs)
	for _, j := range r.ctx.Joiners {
		for _, x := range j {
			if !slices.Contains(ids, x) {
				ids = append(ids, x)
			}
		}
	}
	return core.Audience{Root: core.PrincipalID(r.row.RequesterRoot),
		Request: &core.RequestAudience{Chain: ids, App: string(r.ctx.App)}}
}

// due reports whether an open approval has passed its expiry at now.
func (r record) due(now time.Time) bool {
	s := r.status()
	return (s == core.ApprovalPending || s == core.ApprovalApproved) && !now.Before(r.row.ExpiresAt)
}

func (r record) wrapped() keys.Wrapped {
	w := keys.Wrapped{DEK: r.row.InputWdek}
	if r.row.InputKref != nil {
		w.KeyRef = *r.row.InputKref
	}
	return w
}

func (r record) aad() []byte {
	return sealAAD(r.workspace(), r.id(), r.connection(), r.row.Op, r.row.Dh)
}

// view converts a record to the API view. Every text is display-escaped (DisplayLine, or DisplayText for preview
// bodies) and Escapes names the fields where something was made visible. The sealed input never leaves.
func (r record) view(decisions []store.ApprovalDecision, withPreview bool) core.Approval {
	var dp display
	a := core.Approval{
		ActingUser: r.ctx.ActingUser, ID: r.id(), Workspace: r.workspace(), Call: core.CallID(r.row.CallID), Requester: r.chain(), App: r.ctx.App,
		Connection: r.connection(), Op: r.row.Op, Tier: core.Tier(r.row.Tier),
		Effects: append([]string{}, r.row.Effects...), Critical: r.row.Critical, Summary: dp.line("summary", r.row.Summary),
		Bind: map[string]string{}, Rules: append([]string{}, r.row.Rules...), Approvers: r.spec,
		Quorum: int(r.row.Quorum), Status: r.status(), Decisions: []core.ApprovalDecision{},
		CreatedAt: r.row.CreatedAt, ExpiresAt: r.row.ExpiresAt,
	}
	if r.ctx.ServiceQuestion {
		a.Kind = "service"
		a.ServiceCall = true
	}
	if r.ctx.ServiceChild != "" {
		a.ServiceCall = true
		if r.status() == core.ApprovalExecuting {
			a.NextApproval = r.ctx.ServiceChild
		}
	}
	if len(r.row.Dh) == len(a.DH) {
		a.DH = [32]byte(r.row.Dh)
	}
	if r.row.SessionID != nil {
		a.Session = core.SessionID(*r.row.SessionID)
	}
	if r.ctx.ConnectionLabel != "" {
		a.ConnectionLabel = dp.line("connection_label", r.ctx.ConnectionLabel)
	}
	if r.ctx.Tool != "" {
		a.Tool = dp.line("tool", r.ctx.Tool)
	}
	for k, v := range r.bind {
		key := dp.line("bind key", k)
		a.Bind[key] = dp.line("bind."+key, v)
	}
	if withPreview {
		var p kit.Preview
		if unmarshalJSON(r.row.Preview, &p) == nil {
			a.Preview = kit.Preview{Before: dp.text("preview.before", p.Before), After: dp.text("preview.after", p.After),
				Text: dp.text("preview.text", p.Text)}
			for i, n := range p.RiskNotes {
				a.Preview.RiskNotes = append(a.Preview.RiskNotes, dp.line(fmt.Sprintf("preview.risk_notes[%d]", i), n))
			}
		}
	}
	for i, d := range decisions {
		cd := core.ApprovalDecision{By: core.PrincipalID(d.ByPrincipal), Level: core.Level(d.Level), Verdict: d.Verdict, At: d.At}
		if d.Comment != nil {
			cd.Comment = dp.line(fmt.Sprintf("decisions[%d].comment", i), *d.Comment)
		}
		if d.ViaApp != nil {
			cd.ViaApp = core.AppID(*d.ViaApp)
		}
		a.Decisions = append(a.Decisions, cd)
	}
	switch a.Status {
	case core.ApprovalExecuted, core.ApprovalFailed, core.ApprovalUnknown:
		res := &core.ExecutionResult{Status: a.Status}
		if r.row.ResultCode != nil {
			res.Code = *r.row.ResultCode
		}
		if r.row.ResultSummary != nil {
			res.Summary = dp.line("result.summary", *r.row.ResultSummary)
		}
		a.Result = res
	}
	a.PendingReason = r.pendingReason(decisions) // team.go
	a.File = r.ctx.File.view(&dp)                // file_card.go
	a.Escapes = dp.escapes()
	a.Taint, a.ConfMax = r.ctx.Taint, r.ctx.ConfMax
	a.Categories, a.DecidedAs = slices.Clone(r.ctx.Categories), slices.Clone(r.ctx.DecidedAs)
	a.Group = r.group()
	a.Group.ConnectionLabel = a.ConnectionLabel
	a.Origin = r.origin()
	return a
}
