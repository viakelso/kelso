package httpapi

import (
	"context"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/confirm"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// The confirmation settings (ADR-0027 §4, §6, §7): how the workspace confirms step-ups and approvals. An owner's change
// is made with a confirmation in the current method (the request's own step-up; under floor_passkey its passkey half
// too) and always held for a second owner or admin (202 with the approval of kelso.settings.confirmations@1). A
// workspace with one owner or admin changes them with the host command only (host_only). allow_password_only needs
// acknowledged.

// ConfirmSettings are the confirmation settings as the routes use them (*confirm.Service).
type ConfirmSettings interface {
	Settings(ctx context.Context) (confirm.Settings, error)
	Change(ctx context.Context, p core.Principal, next confirm.Settings, o confirm.ChangeOptions) (confirm.Settings, *core.Approval, error)
	// Person is how user confirms (under per_person their own method), and whether that is a passkey they lack.
	Person(ctx context.Context, user core.UserID) (core.ConfirmMethod, bool, error)
}

func genConfirmSettings(st confirm.Settings) gen.ConfirmationSettings {
	floor, pwd := st.FloorPasskey, st.AllowPasswordOnly
	return gen.ConfirmationSettings{Method: gen.ConfirmSetting(st.Method), FloorPasskey: &floor, AllowPasswordOnly: &pwd,
		MethodChangedAt: st.MethodChangedAt}
}

// GetConfirmationSettings returns the settings in effect.
func (s *Server) GetConfirmationSettings(ctx context.Context, _ gen.GetConfirmationSettingsRequestObject) (gen.GetConfirmationSettingsResponseObject, error) {
	if s.cfg.ConfirmSettings == nil {
		return nil, unavailable("confirmation settings")
	}
	st, err := s.cfg.ConfirmSettings.Settings(ctx)
	if err != nil {
		return nil, err
	}
	return gen.GetConfirmationSettings200JSONResponse{Body: genConfirmSettings(st),
		Headers: gen.GetConfirmationSettings200ResponseHeaders{ETag: nonEmpty(st.ETag())}}, nil
}

// PutConfirmationSettings asks for a change: the same settings answer 200 as they are, any other change 202 with
// the held approval. The step-up is verified only when something would change.
func (s *Server) PutConfirmationSettings(ctx context.Context, req gen.PutConfirmationSettingsRequestObject) (gen.PutConfirmationSettingsResponseObject, error) {
	if s.cfg.ConfirmSettings == nil {
		return nil, unavailable("confirmation settings")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	// The PUT replaces every setting: one left out is refused, never taken as off (turning the floor passkey off by
	// omission would be a weakening nobody asked for).
	if b.FloorPasskey == nil || b.AllowPasswordOnly == nil {
		return nil, kelso.New(problem.InvalidInput, "floor_passkey and allow_password_only are required: the PUT replaces every setting")
	}
	next := confirm.Settings{Method: core.ConfirmMethod(b.Method), FloorPasskey: *b.FloorPasskey,
		AllowPasswordOnly: *b.AllowPasswordOnly}
	o := confirm.ChangeOptions{Acknowledged: b.Acknowledged != nil && *b.Acknowledged, IfMatch: str(req.Params.IfMatch)}
	cur, err := s.cfg.ConfirmSettings.Settings(ctx)
	if err != nil {
		return nil, err
	}
	// Settings that changed since the caller read them are a conflict, even for a request that changes nothing now:
	// it was decided against other settings. The service checks again where it changes them.
	if o.IfMatch != "" && o.IfMatch != cur.ETag() {
		return nil, kelso.New(problem.Conflict, "the confirmation settings changed; reload them")
	}
	if cur.Method == next.Method && cur.FloorPasskey == next.FloorPasskey && cur.AllowPasswordOnly == next.AllowPasswordOnly {
		return confirmSettings200(cur), nil
	}
	if ctx, err = s.steppedUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	st, held, err := s.cfg.ConfirmSettings.Change(ctx, p, next, o)
	if err != nil {
		return nil, err
	}
	if held != nil {
		return gen.PutConfirmationSettings202JSONResponse(genApproval(*held, nil)), nil
	}
	return confirmSettings200(st), nil
}

func confirmSettings200(st confirm.Settings) gen.PutConfirmationSettings200JSONResponse {
	return gen.PutConfirmationSettings200JSONResponse{Body: genConfirmSettings(st),
		Headers: gen.PutConfirmationSettings200ResponseHeaders{ETag: nonEmpty(st.ETag())}}
}
