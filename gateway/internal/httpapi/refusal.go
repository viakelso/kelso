package httpapi

import (
	"context"
	"net/http"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// EventRequestRefused is the audit event of a request refused before the call pipeline: authentication (no or
// invalid credentials, DPoP), scope, the CSRF header, step-up and per-address rate limits (02, 13: a refusal at any
// step produces a typed error and an audit entry). The pipeline audits its own refusals.
const EventRequestRefused = "request.refused"

// DefaultRefusalAuditLimit bounds the refusal entries per client address, so an unauthenticated client can't flood
// the append-only log: past it, refusals are still answered but no longer logged until the bucket refills. An
// authenticated caller has a budget of its own (callerKey) instead of its address's: many callers of many workspaces may
// share one address, and what one of them is refused must not hide the refusals of the others or of a stranger there.
var DefaultRefusalAuditLimit = RateLimit{Burst: 30, Every: 10 * time.Second}

// callerKey is whose budget an authenticated refusal takes from. It names the user and the app, not the principal, so
// that a caller who registers more agents gets no more entries. A managing app has no user.
type callerKey struct {
	wsp  core.WorkspaceID
	root core.PrincipalID
	app  string
}

// auditRefusal appends a request.refused entry for err. p is the principal when one was authenticated. The entry goes to
// the principal's workspace, or to the configured one without a principal, with the managing app if one was proven; it names the method, the route path (never the
// query), the client address and the problem code; nothing of the credentials or the body.
func (s *Server) auditRefusal(r *http.Request, p *core.Principal, err error) {
	if s.cfg.Refusals == nil {
		return
	}
	ri := info(r.Context())
	wsp, now := s.cfg.Workspace, s.now()
	var ok bool
	switch {
	case p != nil:
		wsp = p.Workspace
		ok, _ = s.callerRefusals.allow(callerKey{wsp, p.Root(), p.App}, now)
	case ri.managing != nil:
		ok, _ = s.callerRefusals.allow(callerKey{wsp: wsp, app: string(ri.managing.App)}, now)
	default:
		ok, _ = s.refusalLimit.allow(ri.clientAddr, now)
	}
	if !ok {
		return
	}
	code := kelso.CodeOf(err)
	kind := core.AuditRefusal
	switch code {
	case "unauthenticated", "invalid_dpop", "step_up_required", "authorization_inactive", "authorization_expired":
		kind = core.AuditAuth
	}
	f := map[string]any{"refusal": map[string]any{"code": string(code), "step": "authenticate"}, "method": r.Method}
	if r.URL != nil {
		f["path"] = r.URL.Path
	}
	if ri.clientAddr.IsValid() {
		f["client_addr"] = ri.clientAddr.String()
	}
	if p == nil && ri.managing != nil {
		f["app"], f["kid"] = string(ri.managing.App), ri.managing.Kid
	}
	if p != nil {
		f["principal"] = string(p.ID)
		f["chain"] = map[string]any{"root": string(p.Root()), "leaf": string(p.Chain.Leaf())}
		audit.AddAccess(f, p.Access)
		if p.Session != "" {
			f["session"] = string(p.Session)
		}
	}
	e := core.AuditEntry{Workspace: wsp, Kind: kind, Event: EventRequestRefused, Time: now, Fields: f}
	if aerr := audit.Refused(r.Context(), wsp, kind, func(ctx context.Context) error {
		return s.cfg.Refusals(ctx, e)
	}); aerr != nil {
		s.cfg.Log.ErrorContext(r.Context(), "audit refusal", "err", aerr)
	}
}
