package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/changeset"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// Setup mode (30 Agent-driven setup): for a short time one named agent, and every chain that holds it, makes the
// admin changes on the change-set allowlist directly, as the person who opened the mode with a touch in the browser.
// Its requests run elevated (the opener's roles and scopes then, the opening touch as their step-up), each is logged
// in the mode's change set with its undo, and every audit entry they write names the mode and the agent. The reads
// those changes are built on and checked with (changeset.Readable) run as the opener too, unlogged since they change
// nothing. Nothing else is ever elevated: approval decisions, change sets, setup mode itself, tokens, logins, devices,
// consents, passkeys and members stay refused as for any agent; trust changes and turning the protection against
// steering off are refused where every activation happens (policy.SetupExcludedReasons).

// setupElevation is the open mode that covers p on an allowlisted route or one of the reads it is checked with
// (changeset.Readable), or nil. Only a request the caller's own scopes don't already allow is elevated.
func (s *Server) setupElevation(ctx context.Context, r *http.Request, p core.Principal) (*changeset.Mode, error) {
	// The mode read below is the configured workspace's, and nobody of another one runs as its opener.
	if s.cfg.ChangeSets == nil || p.Workspace != s.cfg.Workspace {
		return nil, nil
	}
	if _, ok := changeset.Allowed(r.Pattern); !ok && !changeset.Readable(r.Pattern) {
		return nil, nil
	}
	if !delegated(p) {
		return nil, nil
	}
	m, err := s.cfg.ChangeSets.Current(ctx, s.cfg.Workspace)
	if err != nil || m == nil || !m.Covers(p) {
		return nil, err
	}
	return m, nil
}

// delegated is a chain under a user that isn't the person themself, the only callers setup mode elevates: the person
// never needs the mode.
func delegated(p core.Principal) bool {
	return p.Root().Kind() == ids.KindUser && p.ID != p.Root() && p.WebSession == ""
}

// asOpener is ctx for a request of the mode's agent that runs as the person who opened the mode: elevated (the
// opening touch is its step-up), and every audit entry it writes names the mode and the agent.
func (s *Server) asOpener(ctx context.Context, m *changeset.Mode, agent core.Principal) (context.Context, core.Principal) {
	as := m.AsOpener(s.cfg.Workspace)
	ctx = core.WithAdminVia(withElevated(ctx, as), core.AdminVia{SetupMode: m.ID, Agent: agent.ID})
	return core.WithPrincipal(ctx, as), as
}

// readInSetupMode runs one of the reads setup mode covers as the opener. It changes nothing, so it isn't logged in
// the mode's set; the gateway's log names the route, the mode and the agent.
func (s *Server) readInSetupMode(ctx context.Context, m *changeset.Mode, agent core.Principal, w http.ResponseWriter,
	r *http.Request, req any, f gen.StrictHandlerFunc) (any, error) {
	s.cfg.Log.InfoContext(ctx, "setup mode: a read runs as the opener", "setup_mode", m.ID, "agent", string(agent.ID), "route", r.Pattern)
	ctx, _ = s.asOpener(ctx, m, agent)
	return f(ctx, w, r, req)
}

// runInSetupMode runs one allowlisted request of the mode's agent as the opener, logged in the mode's set: the log
// is written before the request runs and the request is refused when it can't be (fail closed); once the request
// succeeded the log records what it made, and a request that failed leaves no entry. Undo all covers every change
// whose log was completed; one whose completion failed answers an error, and the mode's end shows it failed with
// changeset.UnfinishedLog, for the person to check and undo by hand.
func (s *Server) runInSetupMode(ctx context.Context, m *changeset.Mode, agent core.Principal, w http.ResponseWriter, r *http.Request,
	req any, f gen.StrictHandlerFunc) (any, error) {
	ctx, as := s.asOpener(ctx, m, agent)
	e, _ := changeset.Allowed(r.Pattern)
	_, params, _ := s.routeOf(r.Method, r.URL.Path)
	body, _ := changeset.Canonical(info(ctx).body)
	var fields map[string]json.RawMessage
	if len(body) > 0 {
		_ = json.Unmarshal(body, &fields)
	}
	if e.Kind == changeset.KindConnectionCreate {
		var scope string
		var err error
		if body, fields, scope, err = s.withScope(ctx, as, body, fields); err != nil {
			return nil, err
		}
		if scope != "" {
			ctx = core.WithConnectionScope(ctx, scope) // what the log says is what is made
		}
	}
	// The diff is only the log's record, never signed or rechecked: past the diff timeout the plain summary stands in.
	dctx, cancel := context.WithTimeout(ctx, s.diffTimeout())
	diff, derr := s.itemDiff(dctx, as, e, params, body, fields)
	if derr == nil && dctx.Err() != nil && ctx.Err() == nil {
		derr = dctx.Err()
	}
	cancel()
	if derr != nil {
		diff = changeset.Diff{Summary: changeset.Describe(e.Route, params, fields), Fields: shownFields(fields)}
	}
	before, err := s.activeVersion(ctx)
	if err != nil {
		return nil, err
	}
	it := changeset.Item{Method: r.Method, Path: r.URL.Path, Route: e.Route, Kind: e.Kind, Body: body, Diff: diff, Undo: e.Undo}
	if e.Undo == changeset.UndoRenameBack {
		if it.Prior, err = s.connectionLabel(ctx, as, params["connection"]); err != nil {
			return nil, err
		}
	}
	logCtx, cancel := audit.Outlive(ctx)
	idx, err := s.cfg.ChangeSets.BeginModeItem(logCtx, s.cfg.Workspace, *m, it, before)
	cancel()
	if errors.Is(err, kelso.New(problem.Conflict, "")) {
		return nil, kelso.New(problem.Conflict, "setup mode ended before the change was made, so it isn't made")
	}
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "setup mode: the change can't be logged in its set, so it isn't made")
	}
	// The touch that opened the mode covers what its log lists, for the opener's own personal connections too.
	ctx = core.WithOwnerTouch(ctx, diff.Reasons)
	resp, err := f(ctx, w, r, req)
	if err != nil {
		logCtx, cancel := audit.Outlive(ctx)
		defer cancel()
		if derr := s.cfg.ChangeSets.DropModeItem(logCtx, s.cfg.Workspace, *m, idx); derr != nil {
			s.cfg.Log.Error("setup mode: a failed change stays logged; when the mode ends it is reported as maybe made, to check by hand", "setup_mode", m.ID, "route", e.Route, "err", derr.Error())
		}
		return resp, err
	}
	raw, _ := json.Marshal(resp)
	var wrapped struct {
		Body json.RawMessage `json:"Body"`
	}
	if json.Unmarshal(raw, &wrapped) == nil && len(wrapped.Body) > 0 {
		raw = wrapped.Body
	}
	if ap := heldApprovalID(raw); ap != "" {
		logCtx, cancel := audit.Outlive(ctx)
		defer cancel()
		if err := s.cfg.ChangeSets.SetItem(logCtx, s.cfg.Workspace, m.ChangeSet, idx, changeset.ItemResult{Status: changeset.ItemFailed,
			Problem: string(problem.Conflict), Detail: "held for approval " + ap + ": a second owner or admin decides it, and it is made " +
				"once approved, outside setup mode; Undo all doesn't cover it"}); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "setup mode: the change is held for approval "+ap+", but the set couldn't record it")
		}
		return resp, nil
	}
	ref := refOf(e.Kind, raw)
	var follow *changeset.FollowUp
	if e.Kind == changeset.KindConnectionCreate {
		var c struct {
			Label string `json:"label"`
		}
		_ = json.Unmarshal(raw, &c)
		follow = &changeset.FollowUp{Kind: "connect", Summary: "Finish connecting " + c.Label +
			": sign in or enter its credential in your browser", Connection: ref}
	}
	logCtx, cancel = audit.Outlive(ctx)
	defer cancel()
	if err := s.cfg.ChangeSets.FinishModeItem(logCtx, s.cfg.Workspace, *m, idx, ref, follow); err != nil {
		s.cfg.Log.Error("setup mode: a change was made but its log not completed", "setup_mode", m.ID, "route", e.Route, "err", err.Error())
		return nil, kelso.Wrap(problem.Internal, err, "setup mode: the change was made, but its log in the set wasn't completed: Undo all doesn't cover it, and when the mode ends it is listed with a notice to check it and undo it by hand")
	}
	return resp, nil
}

func genSetupMode(m changeset.Mode) (gen.SetupMode, error) { return into[gen.SetupMode](m) }

// GetSetupMode answers the open mode to an admin, or to the mode's own agent.
func (s *Server) GetSetupMode(ctx context.Context, _ gen.GetSetupModeRequestObject) (gen.GetSetupModeResponseObject, error) {
	cs, err := s.changeSets()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	m, err := cs.Current(ctx, s.cfg.Workspace)
	if err != nil {
		return nil, err
	}
	var out gen.SetupModeState
	covers := m != nil && delegated(p) && m.Covers(p)
	if m != nil && (isAdmin(p) || covers) {
		g, err := genSetupMode(*m)
		if err != nil {
			return nil, err
		}
		out.Mode, out.CoversYou = &g, &covers
	}
	return gen.GetSetupMode200JSONResponse(out), nil
}

// webAdmin is the caller when it is a person in their own web session with an admin scope: setup mode is opened
// and extended only there, by a touch in the browser, never through a CLI an agent on the machine could drive.
func webAdmin(ctx context.Context) (core.Principal, error) {
	p, err := personAdmin(ctx)
	if err != nil {
		return p, err
	}
	if p.WebSession == "" {
		return p, kelso.New(problem.InsufficientScope, "setup mode is opened in the web admin, with a passkey touch in the browser")
	}
	return p, nil
}

// OpenSetupMode opens setup mode for one of the person's agents.
func (s *Server) OpenSetupMode(ctx context.Context, req gen.OpenSetupModeRequestObject) (gen.OpenSetupModeResponseObject, error) {
	cs, err := s.changeSets()
	if err != nil {
		return nil, err
	}
	p, err := webAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "agent and minutes")
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	m, err := cs.OpenMode(ctx, s.cfg.Workspace, p, req.Body.Agent, int(req.Body.Minutes))
	if err != nil {
		return nil, err
	}
	g, err := genSetupMode(m)
	return gen.OpenSetupMode201JSONResponse(g), err
}

// ExtendSetupMode sets the open mode's end to minutes from now, with a new touch.
func (s *Server) ExtendSetupMode(ctx context.Context, req gen.ExtendSetupModeRequestObject) (gen.ExtendSetupModeResponseObject, error) {
	cs, err := s.changeSets()
	if err != nil {
		return nil, err
	}
	p, err := webAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "minutes")
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	m, err := cs.ExtendMode(ctx, s.cfg.Workspace, p, int(req.Body.Minutes))
	if err != nil {
		return nil, err
	}
	g, err := genSetupMode(m)
	return gen.ExtendSetupMode200JSONResponse(g), err
}

// EndSetupMode ends the open mode: the person (an admin with their own credentials), or the mode's own agent.
func (s *Server) EndSetupMode(ctx context.Context, _ gen.EndSetupModeRequestObject) (gen.EndSetupModeResponseObject, error) {
	cs, err := s.changeSets()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if _, el := elevatedFrom(ctx); el {
		return nil, kelso.New(problem.InsufficientScope, "")
	}
	if !ownSession(p) || !isAdmin(p) {
		m, err := cs.Current(ctx, s.cfg.Workspace)
		if err != nil {
			return nil, err
		}
		if m == nil || !m.Covers(p) {
			return nil, kelso.New(problem.NotFound, "no setup mode of yours is open")
		}
	}
	m, err := cs.EndMode(ctx, s.cfg.Workspace, p.ID)
	if err != nil {
		return nil, err
	}
	g, err := genSetupMode(m)
	return gen.EndSetupMode200JSONResponse(g), err
}
