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
// the append-only log: past it, refusals are still answered but no longer logged until the bucket refills.
var DefaultRefusalAuditLimit = RateLimit{Burst: 30, Every: 10 * time.Second}

// auditRefusal appends a request.refused entry for err. p is the principal when one was authenticated. The entry
// names the method, the route path (never the query), the client address and the problem code; nothing of the
// credentials or the body.
func (s *Server) auditRefusal(r *http.Request, p *core.Principal, err error) {
	if s.cfg.Refusals == nil {
		return
	}
	ri := info(r.Context())
	if ok, _ := s.refusalLimit.allow(ri.clientAddr, s.now()); !ok {
		return
	}
	code := kelso.CodeOf(err)
	kind := core.AuditRefusal
	switch code {
	case "unauthenticated", "invalid_dpop", "step_up_required":
		kind = core.AuditAuth
	}
	f := map[string]any{"refusal": map[string]any{"code": string(code), "step": "authenticate"}, "method": r.Method}
	if r.URL != nil {
		f["path"] = r.URL.Path
	}
	if ri.clientAddr.IsValid() {
		f["client_addr"] = ri.clientAddr.String()
	}
	if p != nil {
		f["principal"] = string(p.ID)
		f["chain"] = map[string]any{"root": string(p.Root()), "leaf": string(p.Chain.Leaf())}
		if p.Session != "" {
			f["session"] = string(p.Session)
		}
	}
	e := core.AuditEntry{Workspace: s.cfg.Workspace, Kind: kind, Event: EventRequestRefused, Time: s.now(), Fields: f}
	if aerr := audit.Refused(r.Context(), s.cfg.Workspace, kind, func(ctx context.Context) error {
		return s.cfg.Refusals(ctx, e)
	}); aerr != nil {
		s.cfg.Log.ErrorContext(r.Context(), "audit refusal", "err", aerr)
	}
}
