package httpapi

import (
	"context"
	"encoding/json"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// Registered apps (ADR-0031): the admin API over Config.Apps (scope admin:apps, checked by the middleware), and the
// user's own list and revocation. Without Config.Apps every route answers internal ("not available in this build"), as
// for every optional port that isn't wired.
//
// Registration always needs a step-up bound to the request; a change needs one when it widens (automated to
// interactive, a lower floor, more scopes, grants, redirect URIs or keys, re-enabling): the handler verifies a
// step-up when one is sent and the registry refuses a widening without one (step_up_required). Names are
// display-escaped on the way out: the admin typed them, but other admins and users read them.

func (s *Server) apps() (core.AppRegistry, error) {
	if s.cfg.Apps == nil {
		return nil, unavailable("apps")
	}
	return s.cfg.Apps, nil
}

// genApp is the API view of an app.
func genApp(a core.App) gen.App {
	grants := make([]gen.AppGrant, len(a.Grants))
	for i, g := range a.Grants {
		grants[i] = gen.AppGrant(g)
	}
	out := gen.App{Id: string(a.App), ClientId: a.ClientID, Name: displayLine(a.Name), RedirectUris: nonNil(a.RedirectURIs),
		Grants: grants, Scopes: nonNil(a.Scopes), Automation: gen.AppAutomation(a.Automation), Status: gen.AppStatus(a.Status),
		CreatedAt: a.CreatedAt.UTC(), JwksUrl: nonEmpty(a.JWKSURL), ChangedBy: nonEmpty(string(a.ChangedBy))}
	if a.MaxLevel != "" {
		l := gen.Level(a.MaxLevel)
		out.Level = &l
	}
	if a.MintTaintFloor != "" {
		f := gen.Taint(a.MintTaintFloor)
		out.MintTaintFloor = &f
	}
	signed, age := a.SignedApprovalDecisions, int(a.MaxAge()/time.Second)
	out.SignedApprovalDecisions, out.ApprovalMaxAge = &signed, &age
	out.WithoutAgent, out.WithoutAgentAt, out.WithoutAgentBy = &a.WithoutAgent, a.WithoutAgentAt, nonEmpty(string(a.WithoutAgentBy))
	return out
}

// maxAgeOf reads approval_max_age from the API: seconds, 0 for the default; a negative value is refused by the
// registry.
func maxAgeOf(v *gen.ApprovalMaxAge) *time.Duration {
	if v == nil {
		return nil
	}
	d := time.Duration(*v) * time.Second
	return &d
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func grantStrings(gs []gen.AppGrant) []string {
	if gs == nil {
		return nil
	}
	out := make([]string, len(gs))
	for i, g := range gs {
		out[i] = string(g)
	}
	return out
}

// jwksBytes re-encodes a JWKS object for the registry, which parses it strictly.
func jwksBytes(o *gen.JSONObject) (json.RawMessage, error) {
	if o == nil {
		return nil, nil
	}
	b, err := json.Marshal(*o)
	if err != nil {
		return nil, kelso.New(problem.InvalidInput, "jwks")
	}
	return b, nil
}

// ListApps lists registered apps.
func (s *Server) ListApps(ctx context.Context, req gen.ListAppsRequestObject) (gen.ListAppsResponseObject, error) {
	reg, err := s.apps()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	limit, cursor := 0, ""
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	if req.Params.Cursor != nil {
		cursor = *req.Params.Cursor
	}
	page, err := reg.List(ctx, p, limit, cursor)
	if err != nil {
		return nil, err
	}
	out := gen.ListApps200JSONResponse{Items: make([]gen.App, len(page.Items)), Complete: page.Complete,
		Next: nonEmpty(page.Next)}
	for i, a := range page.Items {
		out.Items[i] = genApp(a)
	}
	return out, nil
}

// RegisterApp registers an app; it needs a step-up bound to this request.
func (s *Server) RegisterApp(ctx context.Context, req gen.RegisterAppRequestObject) (gen.RegisterAppResponseObject, error) {
	reg, err := s.apps()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	su, err := stepUp(ctx, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	jwks, err := jwksBytes(b.Jwks)
	if err != nil {
		return nil, err
	}
	r := core.AppRegistration{Name: b.Name, RedirectURIs: b.RedirectUris, JWKS: jwks, JWKSURL: str(b.JwksUrl),
		Grants: grantStrings(b.Grants), Scopes: b.Scopes, Automation: core.AppAutomation(b.Automation)}
	if b.Level != nil {
		r.Level = core.Level(*b.Level)
	}
	if b.MintTaintFloor != nil {
		r.MintTaintFloor = core.Taint(*b.MintTaintFloor)
	}
	if b.SignedApprovalDecisions != nil {
		r.SignedApprovalDecisions = *b.SignedApprovalDecisions
	}
	if b.WithoutAgent != nil {
		r.WithoutAgent = *b.WithoutAgent
	}
	if d := maxAgeOf(b.ApprovalMaxAge); d != nil {
		r.ApprovalMaxAge = *d
	}
	a, err := reg.Register(ctx, p, r, &su)
	if err != nil {
		return nil, err
	}
	return gen.RegisterApp201JSONResponse(genApp(a)), nil
}

// GetApp returns one app with its ETag.
func (s *Server) GetApp(ctx context.Context, req gen.GetAppRequestObject) (gen.GetAppResponseObject, error) {
	reg, err := s.apps()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	a, err := reg.Get(ctx, p, core.AppID(req.App))
	if err != nil {
		return nil, err
	}
	return gen.GetApp200JSONResponse{Body: genApp(a), Headers: gen.GetApp200ResponseHeaders{ETag: nonEmpty(a.ETag)}}, nil
}

// UpdateApp changes a registration. A step-up, when sent, is verified against this request, and what it showed the
// change widen is handed to the registry, which compares it under its lock; the registry refuses a widening without
// one. A narrowing needs none.
func (s *Server) UpdateApp(ctx context.Context, req gen.UpdateAppRequestObject) (gen.UpdateAppResponseObject, error) {
	reg, err := s.apps()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	var su *core.StepUp
	if h := req.Params.KelsoStepUp; h != nil && *h != "" {
		if ctx, _, err = s.stepUpGiven(ctx, p, h); err != nil {
			return nil, err
		}
		v, err := stepUp(ctx, h)
		if err != nil {
			return nil, err
		}
		su = &v
	}
	patch, err := appPatch(b)
	if err != nil {
		return nil, err
	}
	a, err := reg.Change(ctx, p, core.AppID(req.App), patch, str(req.Params.IfMatch), su)
	if err != nil {
		return nil, err
	}
	return gen.UpdateApp200JSONResponse(genApp(a)), nil
}

// AppPatchOf reads the body of PATCH /v1/admin/apps/{app} as UpdateApp does: for the step-up over it, which shows
// what the change widens (apps.Registry.ChangeStepUpDetails).
func AppPatchOf(body []byte) (core.AppPatch, error) {
	var b gen.AppPatch
	if err := json.Unmarshal(body, &b); err != nil {
		return core.AppPatch{}, kelso.New(problem.InvalidInput, "body")
	}
	return appPatch(&b)
}

// appPatch is the registry's patch of an API one.
func appPatch(b *gen.AppPatch) (core.AppPatch, error) {
	jwks, err := jwksBytes(b.Jwks)
	if err != nil {
		return core.AppPatch{}, err
	}
	patch := core.AppPatch{Name: b.Name, JWKS: jwks, JWKSURL: b.JwksUrl, Grants: grantStrings(derefSlice(b.Grants))}
	if b.RedirectUris != nil {
		patch.RedirectURIs = *b.RedirectUris
	}
	if b.Scopes != nil {
		patch.Scopes = *b.Scopes
	}
	if b.Level != nil {
		l := core.Level(*b.Level)
		patch.Level = &l
	}
	if b.Automation != nil {
		a := core.AppAutomation(*b.Automation)
		patch.Automation = &a
	}
	if b.MintTaintFloor != nil {
		f := core.Taint(*b.MintTaintFloor)
		patch.MintTaintFloor = &f
	}
	if b.Status != nil {
		st := string(*b.Status)
		patch.Status = &st
	}
	patch.SignedApprovalDecisions, patch.ApprovalMaxAge = b.SignedApprovalDecisions, maxAgeOf(b.ApprovalMaxAge)
	patch.WithoutAgent = b.WithoutAgent
	return patch, nil
}

func derefSlice[T any](p *[]T) []T {
	if p == nil {
		return nil
	}
	return *p
}

// DisableApp disables an app: every family of it ends, and its watches and subscriptions are deleted.
func (s *Server) DisableApp(ctx context.Context, req gen.DisableAppRequestObject) (gen.DisableAppResponseObject, error) {
	reg, err := s.apps()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := reg.Disable(ctx, p, core.AppID(req.App)); err != nil {
		return nil, err
	}
	return gen.DisableApp204Response{}, nil
}

// ListMyApps lists the apps the caller connected. Only the user, through kelso, may: an app's or an agent's token
// gets insufficient_scope (the registry checks it too).
func (s *Server) ListMyApps(ctx context.Context, _ gen.ListMyAppsRequestObject) (gen.ListMyAppsResponseObject, error) {
	reg, err := s.apps()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	list, err := reg.Consents(ctx, p)
	if err != nil {
		return nil, err
	}
	var ends map[string]core.AccessEnd
	if s.cfg.Devices != nil {
		if ends, err = s.cfg.Devices.AccessEnds(ctx, p.Workspace, core.UserID(p.Root())); err != nil {
			return nil, err
		}
	}
	out := gen.ListMyApps200JSONResponse{Items: make([]gen.ConnectedApp, len(list))}
	for i, c := range list {
		out.Items[i] = connectedApp(c)
		if end, ok := ends[string(c.App)]; ok {
			a := accessEnd(end)
			out.Items[i].Access = &a
		}
	}
	return out, nil
}

// connectedApp is the API view of a consent.
func connectedApp(c core.AppConsent) gen.ConnectedApp {
	cons := make([]string, len(c.Connections))
	for j, id := range c.Connections {
		cons[j] = string(id)
	}
	return gen.ConnectedApp{App: string(c.App), Name: displayLine(c.Name), Scopes: nonNil(c.Scopes), Connections: cons,
		Rules: nonNil(c.Rules), ConsentedAt: c.ConsentedAt.UTC()}
}

// changeConsent changes one connection or rule of the caller's consent to app. Adding widens it, so it takes a
// step-up bound to this request; removing takes none.
func (s *Server) changeConsent(ctx context.Context, app string, c core.ConsentChange, header *string) (gen.ConnectedApp, error) {
	reg, err := s.apps()
	if err != nil {
		return gen.ConnectedApp{}, err
	}
	p, err := principal(ctx)
	if err != nil {
		return gen.ConnectedApp{}, err
	}
	if !c.Remove {
		if err := s.verifyStepUp(ctx, p, header); err != nil {
			return gen.ConnectedApp{}, err
		}
	}
	out, err := reg.ChangeConsent(ctx, p, core.AppID(app), c)
	if err != nil {
		return gen.ConnectedApp{}, err
	}
	return connectedApp(out), nil
}

// AddMyAppConnection lets an app the caller connected use one more connection.
func (s *Server) AddMyAppConnection(ctx context.Context, req gen.AddMyAppConnectionRequestObject) (gen.AddMyAppConnectionResponseObject, error) {
	c, err := s.changeConsent(ctx, req.App, core.ConsentChange{Connection: core.ConnectionID(req.Connection)}, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return gen.AddMyAppConnection200JSONResponse(c), nil
}

// RemoveMyAppConnection takes a connection away from an app the caller connected.
func (s *Server) RemoveMyAppConnection(ctx context.Context, req gen.RemoveMyAppConnectionRequestObject) (gen.RemoveMyAppConnectionResponseObject, error) {
	c, err := s.changeConsent(ctx, req.App, core.ConsentChange{Connection: core.ConnectionID(req.Connection), Remove: true}, nil)
	if err != nil {
		return nil, err
	}
	return gen.RemoveMyAppConnection200JSONResponse(c), nil
}

// AddMyAppRule lets an app the caller connected use the connector's connections they add later.
func (s *Server) AddMyAppRule(ctx context.Context, req gen.AddMyAppRuleRequestObject) (gen.AddMyAppRuleResponseObject, error) {
	c, err := s.changeConsent(ctx, req.App, core.ConsentChange{Rule: req.Connector}, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	return gen.AddMyAppRule200JSONResponse(c), nil
}

// RemoveMyAppRule removes a grant rule; the connections that joined by it stay.
func (s *Server) RemoveMyAppRule(ctx context.Context, req gen.RemoveMyAppRuleRequestObject) (gen.RemoveMyAppRuleResponseObject, error) {
	c, err := s.changeConsent(ctx, req.App, core.ConsentChange{Rule: req.Connector, Remove: true}, nil)
	if err != nil {
		return nil, err
	}
	return gen.RemoveMyAppRule200JSONResponse(c), nil
}

// RevokeMyApp revokes the caller's consent to an app and ends every family of it for the caller.
func (s *Server) RevokeMyApp(ctx context.Context, req gen.RevokeMyAppRequestObject) (gen.RevokeMyAppResponseObject, error) {
	reg, err := s.apps()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := reg.Revoke(ctx, p, core.AppID(req.App)); err != nil {
		return nil, err
	}
	return gen.RevokeMyApp204Response{}, nil
}
