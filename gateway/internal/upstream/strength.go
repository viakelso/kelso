package upstream

import (
	"context"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// PasswordOnly reports an amr that says a password and nothing else (ADR-0027 §6).
func PasswordOnly(amr []string) bool {
	return len(amr) > 0 && !slices.ContainsFunc(amr, func(m string) bool { return m != "pwd" })
}

// Proves reports whether an accepted ID token's acr and amr prove what a confirmation at the provider must prove
// (ADR-0027 §2.4, §6): acr in acr_any and amr meeting amr_any, whichever the admin set; and, unless password-only
// sign-ins are allowed, at least one of the two set and an amr that isn't a password alone. It is the one rule the
// confirmation callback holds the confirmation's own token to, whatever the method: under per_person (ADR-0027 §1) a
// confirmation whose token doesn't prove it (a provider that sends no amr for a person who signs in through another
// provider, say) is refused, and that person confirms with a passkey.
func (s Settings) Proves(acr string, amr []string, allowPasswordOnly bool) bool {
	switch {
	case !allowPasswordOnly && len(s.ACRAny) == 0 && len(s.AMRAny) == 0:
		return false
	case len(s.ACRAny) > 0 && !slices.Contains(s.ACRAny, acr):
		return false
	case len(s.AMRAny) > 0 && !slices.ContainsFunc(amr, func(m string) bool { return slices.Contains(s.AMRAny, m) }):
		return false
	case !allowPasswordOnly && PasswordOnly(amr):
		return false
	}
	return true
}

// CanProve reports whether settings can ever take a confirmation at the provider: unless password-only sign-ins are
// allowed, acr_any or amr_any must be set (Proves is false for every token otherwise).
func (s Settings) CanProve(allowPasswordOnly bool) bool {
	return allowPasswordOnly || len(s.ACRAny) > 0 || len(s.AMRAny) > 0
}

// CanProve reports whether user may try a confirmation at the provider: one of their links is at a provider whose
// settings can take one (Settings.CanProve). It reads no sign-in: whether a confirmation proves enough is decided by
// that confirmation's own ID token (Settings.Proves at the callback), so a weaker sign-in never changes what a later
// confirmation needs or which way the person confirms (ADR-0027 §1).
func (s *Service) CanProve(ctx context.Context, user core.UserID, allowPasswordOnly bool) (bool, error) {
	links, err := s.Links(ctx, user)
	if err != nil {
		return false, err
	}
	for _, l := range links {
		p, err := s.provider(ctx, l.IdP)
		if kelso.CodeOf(err) == problem.NotFound {
			continue
		}
		if err != nil {
			return false, err
		}
		if p.Settings.CanProve(allowPasswordOnly) {
			return true, nil
		}
	}
	return false, nil
}
