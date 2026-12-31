package httpapi

import (
	"context"
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/twoperson"
)

// The team settings: the two-person rule and the invite lifetime, in effect as GET shows them. A PUT changes one of
// them. Turning the rule off, or lengthening the invite lifetime, is a widening: it needs step-up, and while the rule
// holds it is held for a second owner or admin (202 with the approval of kelso.settings.team@1). Turning the rule on,
// or shortening the lifetime, goes ahead at once.

// GetTeamSettings returns the settings in effect.
func (s *Server) GetTeamSettings(ctx context.Context, _ gen.GetTeamSettingsRequestObject) (gen.GetTeamSettingsResponseObject, error) {
	if s.cfg.TwoPerson == nil {
		return nil, unavailable("team settings")
	}
	t, err := s.cfg.TwoPerson.Settings(ctx, s.cfg.Workspace)
	if err != nil {
		return nil, err
	}
	return gen.GetTeamSettings200JSONResponse(teamSettingsView(t)), nil
}

// teamSettingsView is the settings in effect, with the invite lifetime's default.
func teamSettingsView(t twoperson.Settings) gen.TeamSettings {
	rule := gen.TeamSettingsTwoPerson(t.TwoPerson)
	ttl := int32(t.InviteTTL / time.Second) //nolint:gosec // G115: read from an integer column, so it fits
	def := int(team.DefaultInviteTTL / time.Second)
	undecided := t.Undecided()
	return gen.TeamSettings{TwoPerson: &rule, TwoPersonUndecided: &undecided, InviteTtl: &ttl, InviteTtlDefault: &def}
}

// teamSettingsWidens checks that b changes exactly one setting, validly, and reports whether turning the rule off
// widens. Whether a new invite lifetime is longer is decided by twoperson.SetInviteTTL against the lifetime it
// replaces, in the transaction that writes it.
func teamSettingsWidens(b gen.TeamSettings) (bool, error) {
	switch {
	case (b.TwoPerson == nil) == (b.InviteTtl == nil):
		return false, kelso.New(problem.InvalidInput, "one of two_person and invite_ttl per request")
	case b.TwoPerson != nil:
		v := string(*b.TwoPerson)
		if v != twoperson.On && v != twoperson.Off {
			return false, kelso.New(problem.InvalidInput, "two_person")
		}
		return v == twoperson.Off, nil
	default:
		if time.Duration(*b.InviteTtl)*time.Second < twoperson.MinInviteTTL {
			return false, kelso.New(problem.InvalidInput, "invite_ttl: at least 60 seconds")
		}
		return false, nil
	}
}

// PutTeamSettings changes one setting. A widening needs step-up, and is held while the rule holds.
func (s *Server) PutTeamSettings(ctx context.Context, req gen.PutTeamSettingsRequestObject) (gen.PutTeamSettingsResponseObject, error) {
	if s.cfg.TwoPerson == nil {
		return nil, unavailable("team settings")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	widens, err := teamSettingsWidens(*b)
	if err != nil {
		return nil, err
	}
	// A step-up the request carries is checked whatever the change; the lifetime's service asks for one when the
	// lifetime it replaces is shorter.
	ctx, stepped, err := s.stepUpGiven(ctx, p, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	var t twoperson.Settings
	var held *core.Approval
	if b.TwoPerson != nil {
		if widens && !stepped {
			return nil, kelso.New(problem.StepUpRequired, "turning the two-person rule off needs step-up")
		}
		t, held, err = s.cfg.TwoPerson.SetTwoPerson(ctx, p, string(*b.TwoPerson))
	} else {
		t, held, err = s.cfg.TwoPerson.SetInviteTTL(ctx, p, time.Duration(*b.InviteTtl)*time.Second, stepped)
	}
	if err != nil {
		return nil, err
	}
	if held != nil {
		return gen.PutTeamSettings202JSONResponse(genApproval(*held, nil)), nil
	}
	return gen.PutTeamSettings200JSONResponse(teamSettingsView(t)), nil
}

// heldApproval returns the approval a change was held for (core.HeldError), if err is one.
func heldApproval(err error) (core.Approval, bool) {
	var h *core.HeldError
	if errors.As(err, &h) {
		return h.Approval, true
	}
	return core.Approval{}, false
}
