package confirm

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/webauthn"
	"viakelso.com/kelso/pkg/evidence"
)

// The floor passkey (ADR-0027 §7). With floor_passkey on in the upstream method, a floor action needs a passkey
// assertion over the same bound value in addition to the upstream confirmation, in two phases on one challenge: the
// callback verifies the upstream half, consumes the ID token and sets upstream_ok_at, and executes nothing; POST
// /v1/confirm/{challenge}/passkey then verifies the assertion over the challenge's bound value and, in one transaction
// that requires both halves on that challenge (the upstream one no older than ChallengeTTL), confirms the step-up for
// its repeated request or records the approval with both evidences. An upstream half on one challenge and a passkey
// half on another never combine.
//
// The floor actions: approving a floor op's call (alone or in a batch) and every change held for a second owner or
// admin (the two-person rule's ops, the confirmation settings, a first passkey: their approvals are floor actions,
// so the second person gives both factors too); and the step-ups of the requests FloorRoutes names: the confirmation
// and provider settings, a widening policy activation or permission settings change, an owner's widening of their
// personal connection's entry, turning the two-person rule off, adding or removing a passkey, and confirming a change
// set. A user's first passkey is held as kelso.passkey.enrol@1 (RegistrationGate) for a second owner or admin, or
// made with a host enrol code.

// FloorClassifier says whether a step-up request is a floor action.
type FloorClassifier func(ctx context.Context, p core.Principal, req core.StepUpRequest) (bool, error)

// FloorRoutes is the gateway's FloorClassifier: the routes whose step-up is always a floor action, and the policy
// changes, which are one when they widen.
type FloorRoutes struct {
	// Activation and Permissions report whether activating a version, or the permission settings body, widens the
	// policy against the active version ifMatch names ("": the active one now).
	Activation  func(ctx context.Context, wsp core.WorkspaceID, version, ifMatch string) (bool, error)
	Permissions func(ctx context.Context, wsp core.WorkspaceID, body json.RawMessage, ifMatch string) (bool, error)
}

// routeAddPasskey registers a passkey: a floor action for a further one, not for a user's first (floorStepUp).
const routeAddPasskey = "POST /v1/me/passkeys" //nolint:gosec // G101: a route, not a credential

// floorAlways are the routes whose step-up is a floor action whatever they carry: the confirmation and provider
// settings; a personal connection's entry, which asks for a step-up only when it widens; adding or removing a passkey
// (a first one aside); and what lets changes run elevated, which can activate a widening version without a step-up of
// its own (confirming or undoing a change set, opening or extending setup mode).
var floorAlways = map[string]bool{
	"PUT /v1/admin/settings/confirmations":      true,
	"POST /v1/admin/identity-providers":         true,
	"PUT /v1/admin/identity-providers/{idp}":    true,
	"DELETE /v1/admin/identity-providers/{idp}": true,
	"PUT /v1/connections/{connection}/policy":   true,
	routeAddPasskey:                           true,
	"DELETE /v1/me/passkeys/{passkey}":        true,
	"POST /v1/admin/change-sets/{id}/confirm": true,
	"POST /v1/admin/change-sets/{id}/undo":    true,
	"POST /v1/admin/setup-mode":               true,
	"POST /v1/admin/setup-mode/extend":        true,
}

// Classify implements FloorClassifier. Turning the two-person rule off is a floor action, and a policy activation or
// permission settings change is one when it widens. One without If-Match is one whatever it does: it is judged at
// the step-up against the version active then, and may run against another.
func (f FloorRoutes) Classify(ctx context.Context, p core.Principal, req core.StepUpRequest) (bool, error) {
	key := req.Method + " " + req.Route
	if floorAlways[key] {
		return true, nil
	}
	ifMatch := ""
	if req.ExpectedVersion != nil {
		ifMatch = *req.ExpectedVersion
	}
	switch key {
	case "PUT /v1/admin/settings/team":
		var b struct {
			TwoPerson string `json:"two_person"`
		}
		if err := json.Unmarshal(req.Body, &b); err != nil {
			return true, nil
		}
		return b.TwoPerson != "on", nil
	case "POST /v1/admin/policies/{version}/activate":
		if ifMatch == "" || f.Activation == nil {
			return true, nil
		}
		return f.Activation(ctx, p.Workspace, req.Params["version"], ifMatch)
	case "PUT /v1/admin/permissions":
		if ifMatch == "" || f.Permissions == nil {
			return true, nil
		}
		return f.Permissions(ctx, p.Workspace, req.Body, ifMatch)
	}
	return false, nil
}

// floorOn reports whether the floor passkey applies: on, under a setting that confirms at the provider (upstream, or
// per_person for the people who confirm there; a passkey confirmation is one already).
func floorOn(st Settings) bool { return st.Method != core.ConfirmPasskey && st.FloorPasskey }

// floorStepUp reports whether a step-up request is a floor action under st.
func (s *Service) floorStepUp(ctx context.Context, p core.Principal, st Settings, req core.StepUpRequest) (bool, error) {
	if !floorOn(st) {
		return false, nil
	}
	return s.floorRequest(ctx, p, req)
}

// floorRequest reports whether a step-up request is a floor action while the floor passkey is on.
func (s *Service) floorRequest(ctx context.Context, p core.Principal, req core.StepUpRequest) (bool, error) {
	if req.Method+" "+req.Route == routeAddPasskey {
		// Adding a passkey is a floor action for a user who has one (ADR-0027 §7). A first passkey can't be: there is
		// no passkey to give. It needs the approved allowance instead (Allow, Consume) with this upstream step-up.
		has, err := s.hasPasskey(ctx, core.UserID(p.Root()))
		if err != nil || !has {
			return false, err
		}
	}
	if s.cfg.Floor == nil {
		return true, nil
	}
	return s.cfg.Floor(ctx, p, req)
}

// floorApprovals reports whether any of the approvals reference names (comma-separated) is a floor action's.
func (s *Service) floorApprovals(ctx context.Context, q *store.Queries, reference string) (bool, error) {
	for _, id := range strings.Split(reference, ",") {
		row, err := q.ConfirmApprovalFloor(ctx, s.wsp(), id)
		if store.IsNotFound(err) {
			continue
		}
		if err != nil {
			return false, internal("approval floor", err)
		}
		if row.Floor {
			return true, nil
		}
	}
	return false, nil
}

// requirePasskey refuses a floor confirmation by a user without a passkey (floor_passkey_required).
func (s *Service) requirePasskey(ctx context.Context, user core.UserID) error {
	has, err := s.hasPasskey(ctx, user)
	if err != nil {
		return err
	}
	if !has {
		return kelso.New(problem.FloorPasskeyRequired, "this needs a passkey as well as the provider, and you have none")
	}
	return nil
}

// floorAge bounds the upstream half of a floor action when the passkey half arrives (ADR-0027 §7: no older than 5
// minutes, the challenge's own bound).
const floorAge = ChallengeTTL

// Allow implements core.RegistrationGate (ADR-0027 §7): with floor_passkey on in the upstream method, a user's first
// passkey is held as kelso.passkey.enrol@1 for a second owner or admin (passkey.enrol_held), unless one approved it
// within the last authn.EnrolCodeTTL; a host enrol code doesn't come here. A further passkey isn't held: its
// registration's step-up is a floor action (FloorRoutes), so it needs an existing passkey.
func (s *Service) Allow(ctx context.Context, p core.Principal) (*core.Approval, error) {
	if p.Workspace != s.cfg.Workspace {
		return nil, kelso.New(problem.WorkspaceMismatch, "")
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	if !floorOn(st) {
		return nil, nil
	}
	user := core.UserID(p.Root())
	if has, err := s.hasPasskey(ctx, user); err != nil || has {
		return nil, err
	}
	apr, _, err := s.deps()
	if err != nil {
		return nil, err
	}
	var row *store.PasskeyEnrolment
	if err := s.tx(ctx, func(q *store.Queries) error {
		r, err := q.PasskeyEnrolmentGet(ctx, s.wsp(), string(user))
		if store.IsNotFound(err) {
			return nil
		}
		row = &r
		return err
	}); err != nil {
		return nil, internal("enrolment", err)
	}
	now := s.now()
	if row != nil && row.ApprovedAt != nil && row.ExpiresAt != nil && now.Before(*row.ExpiresAt) && row.UsedAt == nil {
		return nil, nil
	}
	if row != nil && row.ApprovedAt == nil {
		// The approval it already waits for, while it is still open.
		a, err := apr.Get(ctx, s.cfg.Workspace, core.ApprovalID(row.ApprovalID))
		if err == nil && (a.Status == core.ApprovalPending || a.Status == core.ApprovalApproved) {
			return &a, nil
		}
		if err != nil && kelso.CodeOf(err) != problem.NotFound {
			return nil, err
		}
	}
	if s.cfg.Rule == nil {
		return nil, kelso.New(problem.Internal, "confirm: the two-person rule is not wired")
	}
	a, err := s.cfg.Rule.HoldFor(ctx, p, core.OpPasskeyEnrol, map[string]string{"user": string(user)},
		"Let "+string(user)+" register a first passkey", []string{"a passkey would confirm floor actions as " + string(user)})
	if err != nil {
		return nil, err
	}
	err = s.tx(ctx, func(q *store.Queries) error {
		if err := q.PasskeyEnrolmentHeld(ctx, s.wsp(), string(user), string(a.ID), now); err != nil {
			return internal("hold enrolment", err)
		}
		return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: s.cfg.Workspace, Kind: core.AuditAuth,
			Event: audit.EventPasskeyEnrolHeld, Time: now, Fields: map[string]any{"user": string(user), "approval": string(a.ID)}})
	})
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// Consume implements core.RegistrationGate, as a registration finishes. With the floor passkey on, the registration
// is let through by what its own step-up gave, not by what the user has now (a parallel registration may have stored
// a passkey since that step-up was spent). A step-up that gave a passkey (the floor challenge's passkey half, or a
// passkey-method step-up) registers a further passkey. One that gave the upstream confirmation alone registers only
// on an approved, unexpired allowance, which it uses once in the same transaction (floor_passkey_required
// otherwise). Options begun before the floor passkey was turned on, a second registration on one approval, and
// two registrations racing on one allowance are refused here.
func (s *Service) Consume(ctx context.Context, p core.Principal, stepUp core.ConfirmChallengeID) error {
	if p.Workspace != s.cfg.Workspace {
		return kelso.New(problem.WorkspaceMismatch, "")
	}
	st, err := s.Settings(ctx)
	if err != nil || !floorOn(st) {
		return err
	}
	refused := kelso.New(problem.FloorPasskeyRequired,
		"a first passkey needs a second owner's or admin's approval, used once; ask for it again")
	user := string(p.Root())
	return s.tx(ctx, func(q *store.Queries) error {
		ch, err := q.ConfirmGet(ctx, s.wsp(), string(stepUp))
		if store.IsNotFound(err) {
			return refused
		}
		if err != nil {
			return internal("get step-up", err)
		}
		if ch.Purpose != string(core.ConfirmStepUp) || ch.UsedAt == nil || !eq(ch.UserID, user) {
			return refused
		}
		if ch.Method == string(core.ConfirmPasskey) || ch.Floor {
			return nil // a spent floor challenge had both halves; a passkey-method one, the passkey
		}
		n, err := q.PasskeyEnrolmentUse(ctx, s.now(), s.wsp(), user)
		if err != nil {
			return internal("use enrolment", err)
		}
		if n != 1 {
			return refused
		}
		return nil
	})
}

// enrolOp runs an approved kelso.passkey.enrol@1: the user may register a first passkey for authn.EnrolCodeTTL, as
// with an enrol code.
type enrolOp struct{ s *Service }

func (o enrolOp) Execute(ctx context.Context, q *store.Queries, a core.Approval) ([]byte, error) {
	user := a.Bind["user"]
	if a.Connection != "" || q == nil || a.Workspace != o.s.cfg.Workspace || user == "" || string(a.Requester.Root()) != user {
		return nil, kelso.New(problem.Conflict, "the enrolment does not match its approval")
	}
	now := o.s.now()
	exp := now.Add(authn.EnrolCodeTTL)
	n, err := q.PasskeyEnrolmentApproved(ctx, store.PasskeyEnrolmentApprovedParams{Now: now, ExpiresAt: exp,
		WorkspaceID: o.s.wsp(), UserID: user, ApprovalID: string(a.ID)})
	if err != nil {
		return nil, internal("approve enrolment", err)
	}
	if n != 1 {
		return nil, kelso.New(problem.Conflict, "the enrolment was asked for again since")
	}
	return json.Marshal(map[string]any{"user": user, "expires_at": exp.Format(time.RFC3339)})
}

// floorPasskey is the passkey half of a floor action (ADR-0027 §7): an assertion by the challenge user's passkey over
// the challenge's bound value, after its upstream half and within floorAge of it, in one transaction that requires
// both halves on this challenge. A step-up is then confirmed for its repeated request to spend; an approval is
// recorded with both evidences ([upstream-evidence, webauthn-evidence]). A refusal appends confirm.failed (floor).
func (s *Service) floorPasskey(ctx context.Context, p core.Principal, ch store.ConfirmChallenge, credential json.RawMessage, c core.ClientInfo) (string, error) {
	apr, pks, err := s.deps()
	if err != nil {
		return "", err
	}
	now := s.now()
	switch {
	case ch.UsedAt != nil || ch.ConfirmedAt != nil || ch.DeniedAt != nil || !now.Before(ch.ExpiresAt):
		return "", s.floorRefused(ctx, ch, kelso.New(problem.NotFound, "challenge"))
	case ch.UpstreamOkAt == nil || !ch.UpstreamOkAt.After(now.Add(-floorAge)):
		return "", s.floorRefused(ctx, ch, kelso.New(problem.FloorPasskeyRequired, "confirm at the identity provider first"))
	case !eq(ch.UserID, string(p.Root())):
		return "", kelso.New(problem.NotFound, "challenge")
	case ch.Purpose == string(core.ConfirmApproval) && (ch.UpstreamExp == nil || !now.Before(ch.UpstreamExp.Add(evidence.UpstreamMaxSkew))):
		// The upstream half's ID token goes into the decision, checked at this time: expired by now (the evidence's
		// own bound, exp plus the skew), it is refused before the passkey is asked, and the approver starts again.
		return "", s.floorRefused(ctx, ch, kelso.New(problem.ConfirmationStale, "the provider's confirmation expired; confirm at the provider again"))
	}
	value := ch.BoundHash
	if ch.Purpose == string(core.ConfirmStepUp) {
		value = core.FloorStepUpValue(ch.ID, ch.BoundHash)
	}
	if err := pks.VerifyConfirmAssertion(ctx, p, value, credential, c); err != nil {
		return "", err
	}
	since := now.Add(-floorAge)
	if ch.Purpose == string(core.ConfirmStepUp) {
		err := s.tx(ctx, func(q *store.Queries) error {
			if err := s.floorStill(ctx, q); err != nil {
				return err
			}
			_, err := q.ConfirmMarkFloorConfirmed(ctx, now, s.wsp(), ch.ID, since)
			if store.IsNotFound(err) {
				return kelso.New(problem.NotFound, "challenge")
			}
			return err
		})
		if err != nil {
			return "", s.floorRefused(ctx, ch, internal("confirm floor", err))
		}
		return core.ConfirmStatusConfirmed, nil
	}
	if ch.Purpose != string(core.ConfirmApproval) {
		return "", kelso.New(problem.InvalidInput, "only a step-up or an approval is a floor action")
	}
	a, err := webauthnEvidence(credential, string(p.Root()))
	if err != nil {
		return "", err
	}
	if ch.UpstreamIdt == nil || ch.UpstreamClient == nil || ch.UpstreamIss == nil || ch.UpstreamSub == nil {
		return "", internal("floor approval", errors.New("upstream half without its token"))
	}
	key, err := evidence.ParseUpstreamKey(ch.UpstreamKey)
	if err != nil {
		return "", internal("floor approval key", err)
	}
	// The decider is the person whose web session started the confirmation, as that session stands now.
	dp, err := pks.SessionPrincipal(ctx, core.UserID(p.Root()), deref(ch.SessionID))
	if err != nil {
		return "", s.floorRefused(ctx, ch, err)
	}
	pk, err := apr.EvidenceKey(ctx, p.Workspace, a.Cred)
	if err != nil {
		return "", s.floorRefused(ctx, ch, err)
	}
	var decided []core.ApprovalID
	err = s.tx(ctx, func(q *store.Queries) error {
		if err := s.floorStill(ctx, q); err != nil {
			return err
		}
		if _, err := q.ConfirmSpendFloor(ctx, now, s.wsp(), ch.ID, since); store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "challenge")
		} else if err != nil {
			return internal("spend floor challenge", err)
		}
		decided, err = apr.DecideUpstream(ctx, q, dp, approvals.UpstreamDecision{Challenge: core.ConfirmChallengeID(ch.ID),
			ChallengeCreatedAt: ch.CreatedAt, Bound: ch.BoundHash, Reference: ch.Reference, Issuer: *ch.UpstreamIss,
			Subject: *ch.UpstreamSub, IDToken: *ch.UpstreamIdt, Key: key, ClientID: *ch.UpstreamClient, FloorPasskey: true, Passkey: &a, PasskeyKey: pk})
		return err
	})
	if err != nil {
		return "", s.floorRefused(ctx, ch, err)
	}
	s.decided(ctx, apr, decided)
	return core.ConfirmStatusConfirmed, nil
}

// floorStill checks, in the completing transaction, that the floor passkey still applies: a settings change ends
// the open challenges, and this holds whatever ran in between.
func (s *Service) floorStill(ctx context.Context, q *store.Queries) error {
	st, err := s.settingsIn(ctx, q)
	if err != nil {
		return err
	}
	if !floorOn(st) {
		return kelso.New(problem.ConfirmationMethodMismatch, "the confirmation settings changed")
	}
	return nil
}

// webauthnEvidence is the WebAuthn evidence of a passkey assertion (AuthenticationResponseJSON) by who, without its
// statement (the approval service sets st and i per item).
func webauthnEvidence(credential json.RawMessage, who string) (evidence.Evidence, error) {
	a, err := webauthn.ParseAssertion(credential)
	if err != nil {
		return evidence.Evidence{}, kelso.New(problem.InvalidInput, "credential")
	}
	return evidence.Evidence{Who: who, Cred: a.CredentialID, WA: evidence.Assertion{AD: a.AuthenticatorData,
		CDJ: a.ClientDataJSON, Sig: a.Signature}}, nil
}

// floorRefused appends confirm.failed (floor) for a refused passkey half, also when the caller has gone, and returns err. Internal errors aren't
// refusals of the person and are returned as they are.
func (s *Service) floorRefused(ctx context.Context, ch store.ConfirmChallenge, err error) error {
	switch kelso.CodeOf(err) {
	case problem.Internal, "":
		return err
	}
	f := map[string]any{"reason": audit.ConfirmFailedFloor, "challenge_id": ch.ID, "user": deref(ch.UserID),
		"method": string(core.ConfirmUpstream), "problem": string(kelso.CodeOf(err))}
	ctx, cancel := audit.Detached(ctx)
	defer cancel()
	if aerr := s.tx(ctx, func(q *store.Queries) error {
		return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: s.cfg.Workspace, Kind: core.AuditAuth,
			Event: audit.EventConfirmFailed, Time: s.now(), Fields: f})
	}); aerr != nil {
		return internal("audit confirm.failed", aerr)
	}
	return err
}
