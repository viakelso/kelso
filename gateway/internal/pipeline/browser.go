package pipeline

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// The decision rules of the gateway's calls at a browser provider (38 The grants that end and find sessions), which are also
// the authority that their audit entries name. Whether a session may have a browser was decided when it was opened, and is
// checked again before its start (gateway/internal/browsers); no rule and no lost access can keep a browser from ending.
const (
	browserSessionRule = "browser_session" // ending the browser of a stored record, and asking what became of it
	browserSearchRule  = "browser_search"  // looking for browsers with this workspace's mark
	browserOpenerRule  = "browser_opener"  // on the access of whoever opens the session, or connects the profile
)

func browserRule(role string) string {
	switch role {
	case manifest.BrowserEnd, manifest.BrowserStatus:
		return browserSessionRule
	case manifest.BrowserFind:
		return browserSearchRule
	}
	return browserOpenerRule
}

// Browser makes one call at a browser provider and returns its answer, which can hold a browser's address: it goes to the
// caller alone, and into no screening, record or log.
func (p *Pipeline) Browser(ctx context.Context, c core.BrowserCall) (json.RawMessage, error) {
	chain := core.Chain{IDs: []core.PrincipalID{c.Root}}
	if h, err := grant.ChainHash(string(c.Root)); err == nil {
		chain.Hash = [32]byte(h)
	}
	r := &run{p: p, call: core.CallID(ids.New(ids.PrefixCall)), input: c.Input, browser: &c,
		pr: core.Principal{Workspace: c.Workspace, ID: c.Root, Kind: c.Root.Kind(), Chain: chain}}
	ctx = core.WithBrowser(core.WithCall(ctx, r.call), c.Role)
	if err := r.browser1to5(ctx); err != nil {
		return nil, r.refuse(ctx, err)
	}
	resp, err := r.execute(ctx, core.RunRequest{Call: r.call, Descriptor: r.desc, Decision: r.decision, Def: r.def,
		Op: r.op, Input: r.input, DH: r.dh, Until: c.Until})
	return resp.Output, err
}

func (r *run) browser1to5(ctx context.Context) error {
	c, cat := r.browser, r.p.cfg.Catalog
	r.enter(StepAuthenticate)
	if c.Root == "" || c.Workspace == "" {
		return kelso.New(problem.Unauthenticated, "")
	}
	r.enter(StepResolve)
	con, err := cat.Connection(ctx, r.pr, string(c.Provider))
	if err != nil {
		return err
	}
	def, op, err := cat.Resolve(ctx, r.pr, string(c.Provider), manifest.BrowserOp(con.Connector, c.Role), 0)
	if err != nil {
		return err
	}
	if def.Browser == "" || def.Browser != c.Role {
		return kelso.New(problem.NotFound, "browser provider")
	}
	if c.Role == manifest.BrowserStart {
		if err := r.canEnd(ctx, def.Connection); err != nil {
			return err
		}
	}
	if err := r.describeOwn(ctx, def, op); err != nil {
		return err
	}
	r.decideOwn(browserRule(c.Role))
	return nil
}

// canEnd refuses a start on a connection where the broker, as far as it has reported, wouldn't let the gateway end the
// browser, ask about it or find it again.
func (r *run) canEnd(ctx context.Context, con core.ConnectionRef) error {
	limit := con.Ceiling
	if limit == nil || con.Access != brokerlocal.AccessReadWrite || len(limit.Roots) > 0 && !slices.Contains(limit.Roots, string(r.browser.Root)) {
		return kelso.New(problem.SourceForbidden, "the broker's limits for this connection don't let kelso end a browser")
	}
	for _, role := range []string{manifest.BrowserEnd, manifest.BrowserStatus, manifest.BrowserFind} {
		id := manifest.BrowserOp(con.Connector, role)
		if !brokerlocal.OpsAllow(limit.Ops, id) {
			return kelso.New(problem.SourceForbidden, "the broker's limits for this connection leave out "+id)
		}
		if _, _, err := r.p.cfg.Catalog.Resolve(core.WithBrowser(ctx, role), r.pr, string(con.ID), id, 0); err != nil {
			return err
		}
	}
	return nil
}

// judgedByCaller keeps the judge that ctx has for a start or an address: whether the session may still have its browser is for
// the browser sessions to say, not for the policy of the provider's connection. An end, a status and a search have none, so
// that nothing keeps a browser from ending.
func (r *run) judgedByCaller(ctx context.Context) context.Context {
	j := core.JudgeFrom(ctx)
	if j == nil {
		return ctx
	}
	return core.WithJudge(ctx, core.Judge{May: j.May, Caller: func(context.Context) (core.Principal, error) { return r.pr, nil }})
}

func (r *run) browserFields(f map[string]any) {
	c := r.browser
	f["authorized_by"] = browserRule(c.Role)
	if browserRule(c.Role) != browserOpenerRule {
		f["actor"] = "system"
	}
	b := map[string]any{}
	if c.Session != "" {
		b["session"] = c.Session
	}
	if c.Run != "" {
		b["run"] = c.Run
	}
	if c.Reason != "" {
		b["reason"] = c.Reason
	}
	if len(b) > 0 {
		f["browser"] = b
	}
}

// browserDone records a call that the provider answered.
func (r *run) browserDone(ctx context.Context, out json.RawMessage, res core.RunResult, start time.Time) (CallResponse, error) {
	r.enter(StepLog)
	entry := r.entry(core.AuditCall, "call.completed")
	r.addExecution(entry.Fields, res)
	entry.Fields["result"] = map[string]any{"status": StatusOK, "http": res.Status, "ms": r.p.cfg.Clock.Now().Sub(start).Milliseconds()}
	resp := CallResponse{Call: r.call, Status: StatusOK, Output: out, Decision: r.decision, DH: r.dh}
	if err := audit.Ran(r.kept(ctx), r.pr.Workspace, entry.Kind, func(ctx context.Context) error {
		return r.end(ctx, resp, nil, func(q *store.Queries) error { return r.p.cfg.Audit.Append(ctx, q, entry) })
	}); err != nil {
		return resp, r.afterAnswer(err, res)
	}
	return resp, r.ended()
}
