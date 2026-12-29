package confirm

import (
	"context"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// Per person (ADR-0027 §1). Under the per_person setting each person confirms in the strongest way they have: a
// passkey is never weaker, so it is accepted from anyone who has one and is their default; someone without one
// confirms at the provider when it can take confirmations (acr_any/amr_any set, or password-only sign-ins allowed:
// upstream.Settings.CanProve). Whether a confirmation at the provider proves enough is decided by its own fresh ID
// token at the callback (upstream.Settings.Proves), never by an earlier sign-in, so a weaker sign-in changes nothing
// about what a later confirmation needs. A person whose provider can't prove it (one that sends no amr for people
// who sign in through another provider, say) needs a passkey, which they get through an enrol code or an approved
// kelso.passkey.enrol@1, never from a sign-in alone. The passkey and upstream settings keep their one method for
// everyone.

// canProve reports whether user may try a confirmation at the provider under st (upstream.Service.CanProve).
func (s *Service) canProve(ctx context.Context, st Settings, user core.UserID) (bool, error) {
	if s.cfg.Upstream == nil {
		return false, nil
	}
	return s.cfg.Upstream.CanProve(ctx, user, st.AllowPasswordOnly)
}

// personMethod is how user confirms by default under st: passkey or upstream.
func (s *Service) personMethod(ctx context.Context, st Settings, user core.UserID) (core.ConfirmMethod, error) {
	if st.Method != core.ConfirmPerPerson {
		return st.Method, nil
	}
	has, err := s.hasPasskey(ctx, user)
	if err != nil || has {
		return core.ConfirmPasskey, err
	}
	ok, err := s.canProve(ctx, st, user)
	if err != nil || !ok {
		return core.ConfirmPasskey, err
	}
	return core.ConfirmUpstream, nil
}

// accepts refuses (confirmation_method_mismatch) a confirmation of user in method m that st doesn't take.
func (s *Service) accepts(ctx context.Context, st Settings, user core.UserID, m core.ConfirmMethod) error {
	switch {
	case st.Method != core.ConfirmPerPerson && m != st.Method:
		if st.Method == core.ConfirmUpstream {
			return kelso.New(problem.ConfirmationMethodMismatch, "this workspace confirms at its identity provider")
		}
		return kelso.New(problem.ConfirmationMethodMismatch, "this workspace confirms with a passkey")
	case st.Method != core.ConfirmPerPerson, m == core.ConfirmPasskey:
		return nil
	case m != core.ConfirmUpstream:
		return kelso.New(problem.ConfirmationMethodMismatch, "")
	}
	ok, err := s.canProve(ctx, st, user)
	if err != nil {
		return err
	}
	if !ok {
		return kelso.New(problem.ConfirmationMethodMismatch,
			"your identity provider can't confirm here: confirm with your passkey")
	}
	return nil
}

// chosen is the method a challenge of user is made in under st: the one the request asked for
// (core.WithConfirmMethod), which st must accept, or the person's own.
func (s *Service) chosen(ctx context.Context, st Settings, user core.UserID) (core.ConfirmMethod, error) {
	if m := core.RequestedConfirmMethod(ctx); m != "" {
		return m, s.accepts(ctx, st, user, m)
	}
	return s.personMethod(ctx, st, user)
}

// MethodFor implements core.Confirmer.
func (s *Service) MethodFor(ctx context.Context, wsp core.WorkspaceID, user core.UserID) (core.ConfirmMethod, error) {
	if wsp != s.cfg.Workspace {
		return "", kelso.New(problem.WorkspaceMismatch, "")
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return "", err
	}
	return s.personMethod(ctx, st, user)
}

// Accepts implements core.Confirmer.
func (s *Service) Accepts(ctx context.Context, wsp core.WorkspaceID, user core.UserID, m core.ConfirmMethod) error {
	if wsp != s.cfg.Workspace {
		return kelso.New(problem.WorkspaceMismatch, "")
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return err
	}
	return s.accepts(ctx, st, user, m)
}

// Person is how user confirms here (MethodFor), and whether that is a passkey they don't have yet: the web admin
// asks them to add one right after they sign in (GET /v1/me passkey_needed), through an enrol code or an approved
// kelso.passkey.enrol@1.
func (s *Service) Person(ctx context.Context, user core.UserID) (core.ConfirmMethod, bool, error) {
	m, err := s.MethodFor(ctx, s.cfg.Workspace, user)
	if err != nil || m != core.ConfirmPasskey {
		return m, false, err
	}
	has, err := s.hasPasskey(ctx, user)
	return m, !has, err
}
