package fakes

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

var _ core.PasskeyService = (*PasskeyService)(nil)

// PasskeyService is an in-memory PasskeyService without WebAuthn: any response whose challenge id was issued by it
// is accepted. Enrol accepts the code in Code; sign-in and enrolment sign in as Principal. Step-ups are bound to
// the creating principal and request; Complete marks one completed with the given assertion. AddPasskey and
// RemovePasskey need a completed step-up of the caller's (its challenge id in StepUp.Assertion) and spend it.
type PasskeyService struct {
	mu        sync.Mutex
	Clock     core.Clock
	Code      string
	Principal core.Principal
	passkeys  []core.Passkey
	issued    map[string]string // challenge id → kind
	stepUps   map[string]*fakeStepUp
	signedOut map[core.PrincipalID]bool
	// Details, when set, gives a step-up's details (core.WebAuthnOptions.Details) for its request.
	Details func(core.StepUpRequest) []string
	// Held, when set, holds AddPasskeyOptions for it (a first passkey under floor_passkey).
	Held *core.Approval
}

type fakeStepUp struct {
	creator core.PrincipalID
	root    core.PrincipalID
	hash    [32]byte
	req     core.StepUpRequest
	summary string
	used    bool
	denied  bool
	exp     time.Time
	a       *core.StepUpAssertion
}

func (s *PasskeyService) now() time.Time {
	if s.Clock != nil {
		return s.Clock.Now()
	}
	return time.Now()
}

func (s *PasskeyService) issue(kind string) core.WebAuthnOptions {
	if s.issued == nil {
		s.issued = map[string]string{}
	}
	id := ids.New(ids.PrefixConfirmChallenge)
	s.issued[id] = kind
	return core.WebAuthnOptions{ChallengeID: id, PublicKey: json.RawMessage(`{"challenge":"ZmFrZQ","userVerification":"required"}`)}
}

func (s *PasskeyService) take(id, kind string) error {
	if s.issued[id] != kind {
		return kelso.New(problem.Unauthenticated, "")
	}
	delete(s.issued, id)
	return nil
}

func (s *PasskeyService) signedIn() core.SignedIn {
	return core.SignedIn{Principal: s.Principal, Handle: "owner", Cookie: ids.New(ids.PrefixWebSession),
		IdleExpiresAt: s.now().Add(2 * time.Hour), ExpiresAt: s.now().Add(12 * time.Hour)}
}

// EnrolOptions implements core.PasskeyService.
func (s *PasskeyService) EnrolOptions(_ context.Context, req core.EnrolRequest, _ core.ClientInfo) (core.WebAuthnOptions, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Code == "" || req.Code != s.Code {
		return core.WebAuthnOptions{}, kelso.New(problem.Unauthenticated, "")
	}
	s.Code = ""
	return s.issue("register"), nil
}

// EnrolComplete implements core.PasskeyService.
func (s *PasskeyService) EnrolComplete(_ context.Context, r core.WebAuthnResponse, _ core.ClientInfo) (core.SignedIn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.take(r.ChallengeID, "register"); err != nil {
		return core.SignedIn{}, err
	}
	s.passkeys = append(s.passkeys, core.Passkey{ID: core.PasskeyID(ids.New(ids.PrefixPasskey)), Name: r.Name, CreatedAt: s.now()})
	return s.signedIn(), nil
}

// SignInOptions implements core.PasskeyService.
func (s *PasskeyService) SignInOptions(context.Context, core.ClientInfo) (core.WebAuthnOptions, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issue("sign_in"), nil
}

// SignIn implements core.PasskeyService.
func (s *PasskeyService) SignIn(_ context.Context, r core.WebAuthnResponse, _ core.ClientInfo) (core.SignedIn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.take(r.ChallengeID, "sign_in"); err != nil {
		return core.SignedIn{}, err
	}
	return s.signedIn(), nil
}

// SignOut implements core.PasskeyService.
func (s *PasskeyService) SignOut(_ context.Context, p core.Principal, _ bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signedOut == nil {
		s.signedOut = map[core.PrincipalID]bool{}
	}
	s.signedOut[p.ID] = true
	return nil
}

// StepUpOptions implements core.PasskeyService.
func (s *PasskeyService) StepUpOptions(_ context.Context, p core.Principal, req core.StepUpRequest, h [32]byte) (core.WebAuthnOptions, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k := p.ID.Kind(); k != ids.KindUser && k != ids.KindDevice {
		return core.WebAuthnOptions{}, kelso.New(problem.InsufficientScope, "a step-up needs a user or a CLI device")
	}
	o := s.issue("step_up")
	if s.Details != nil {
		o.Details = s.Details(req)
	}
	if s.stepUps == nil {
		s.stepUps = map[string]*fakeStepUp{}
	}
	s.stepUps[o.ChallengeID] = &fakeStepUp{creator: p.ID, root: p.Root(), hash: h, req: req,
		summary: req.Method + " " + req.Route, exp: s.now().Add(core.StepUpTTL)}
	return o, nil
}

// spend uses up a completed step-up p created; step_up_required otherwise.
func (s *PasskeyService) spend(p core.Principal, su core.StepUp) error {
	f := s.stepUps[su.Assertion.ChallengeID]
	if f == nil || f.creator != p.ID || f.a == nil || f.used || !s.now().Before(f.exp) {
		return kelso.New(problem.StepUpRequired, "")
	}
	f.used = true
	return nil
}

// Complete deposits an assertion for a step-up, as the browser hand-off would.
func (s *PasskeyService) Complete(challengeID string, a core.StepUpAssertion) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if su := s.stepUps[challengeID]; su != nil {
		a.ChallengeID = challengeID
		su.a = &a
	}
}

// StepUpStatus implements core.PasskeyService.
func (s *PasskeyService) StepUpStatus(_ context.Context, p core.Principal, id string) (core.StepUpStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	su := s.stepUps[id]
	if su == nil || su.creator != p.ID {
		return core.StepUpStatus{}, kelso.New(problem.NotFound, "step-up")
	}
	if su.denied {
		return core.StepUpStatus{}, kelso.New(problem.StepUpDenied, "")
	}
	st := core.StepUpStatus{ChallengeID: id, Status: core.StepUpPending, Summary: su.summary, ExpiresAt: su.exp}
	switch {
	case su.used:
		st.Status = core.StepUpConsumed
	case !s.now().Before(su.exp):
		st.Status = core.StepUpExpired
	case su.a != nil:
		st.Status, st.Assertion = core.StepUpCompleted, su.a
	}
	return st, nil
}

// StepUpHandOff implements core.PasskeyService.
func (s *PasskeyService) StepUpHandOff(_ context.Context, p core.Principal, id string) (core.StepUpHandOff, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	su := s.stepUps[id]
	if su == nil || p.WebSession == "" || su.root != p.Root() || su.used || su.denied || !s.now().Before(su.exp) {
		return core.StepUpHandOff{}, kelso.New(problem.NotFound, "step-up")
	}
	via := "cli"
	if su.creator.Kind() == ids.KindUser {
		via = "web"
	}
	return core.StepUpHandOff{ChallengeID: id, Summary: su.summary, RequestHash: su.hash, Request: su.req,
		RequestedBy: core.StepUpRequester{Principal: su.creator, Kind: su.creator.Kind(), Via: via}, ExpiresAt: su.exp,
		Options: core.WebAuthnOptions{ChallengeID: id, PublicKey: json.RawMessage(`{"challenge":"ZmFrZQ"}`)}}, nil
}

// CompleteStepUpHandOff implements core.PasskeyService.
func (s *PasskeyService) CompleteStepUpHandOff(_ context.Context, p core.Principal, a core.StepUpAssertion, _ core.ClientInfo) error {
	s.mu.Lock()
	su := s.stepUps[a.ChallengeID]
	ok := su != nil && p.WebSession != "" && su.root == p.Root() && su.a == nil && !su.used && !su.denied && s.now().Before(su.exp)
	s.mu.Unlock()
	if !ok {
		return kelso.New(problem.NotFound, "step-up")
	}
	s.Complete(a.ChallengeID, a)
	return nil
}

// DenyStepUpHandOff implements core.PasskeyService.
func (s *PasskeyService) DenyStepUpHandOff(_ context.Context, p core.Principal, id string, _ core.ClientInfo) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	su := s.stepUps[id]
	if su == nil || p.WebSession == "" || su.root != p.Root() || su.a != nil || su.used || su.denied || !s.now().Before(su.exp) {
		return kelso.New(problem.NotFound, "step-up")
	}
	su.denied = true
	return nil
}

// ListPasskeys implements core.PasskeyService.
func (s *PasskeyService) ListPasskeys(context.Context, core.Principal) ([]core.Passkey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]core.Passkey(nil), s.passkeys...), nil
}

// AddPasskeyOptions implements core.PasskeyService.
func (s *PasskeyService) AddPasskeyOptions(context.Context, core.Principal) (core.WebAuthnOptions, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Held != nil {
		return core.WebAuthnOptions{}, &core.HeldError{Approval: *s.Held}
	}
	return s.issue("register"), nil
}

// AddPasskey implements core.PasskeyService.
func (s *PasskeyService) AddPasskey(_ context.Context, p core.Principal, r core.WebAuthnResponse, su core.StepUp) (core.Passkey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.spend(p, su); err != nil {
		return core.Passkey{}, err
	}
	if err := s.take(r.ChallengeID, "register"); err != nil {
		return core.Passkey{}, err
	}
	pk := core.Passkey{ID: core.PasskeyID(ids.New(ids.PrefixPasskey)), Name: r.Name, CreatedAt: s.now()}
	s.passkeys = append(s.passkeys, pk)
	return pk, nil
}

// RemovePasskey implements core.PasskeyService.
func (s *PasskeyService) RemovePasskey(_ context.Context, p core.Principal, id core.PasskeyID, su core.StepUp) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.spend(p, su); err != nil {
		return err
	}
	for i, pk := range s.passkeys {
		if pk.ID == id {
			if len(s.passkeys) == 1 {
				return kelso.New(problem.Conflict, "the last passkey can't be removed")
			}
			s.passkeys = append(s.passkeys[:i], s.passkeys[i+1:]...)
			return nil
		}
	}
	return kelso.New(problem.NotFound, "passkey")
}
