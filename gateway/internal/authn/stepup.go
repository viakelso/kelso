package authn

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/webauthn"
)

// stepUpLabel separates step-up challenges from every other use of the workspace MAC key.
const stepUpLabel = "kelso-step-up-v1"

// stepUpNonceBytes is the random part of a step-up challenge.
const stepUpNonceBytes = 32

// StepUpMessage is what the workspace MAC key authenticates for a step-up challenge (05 Step-up, 11 Key hierarchy):
// the binder (web session or token family id, length-prefixed), the request hash, the nonce and the expiry (Unix
// seconds, big endian).
func StepUpMessage(binder string, requestHash [32]byte, nonce []byte, exp time.Time) []byte {
	m := binary.BigEndian.AppendUint16(nil, uint16(min(len(binder), 0xffff))) // #nosec G115 -- clamped
	m = append(m, binder...)
	m = append(m, requestHash[:]...)
	m = append(m, nonce...)
	ts, _ := binary.Append(nil, binary.BigEndian, exp.Unix()) // int64, 8 bytes; can't fail for a fixed-size value
	return append(m, ts...)
}

// stepUpChallenge makes a step-up challenge: nonce || MAC key version (uint32, big endian) ||
// HMAC-SHA256(workspace MAC key, label, StepUpMessage). The passkey signature covers clientDataJSON, which carries the
// challenge, so the signature commits to the binder, the exact request and the expiry. The step_up audit entry
// records the binder, request hash, expiry and the assertion itself, so whoever holds the MAC key can check later
// what was signed; the challenge record makes it single-use.
func (s *Service) stepUpChallenge(ctx context.Context, binder string, requestHash [32]byte, exp time.Time) ([]byte, error) {
	nonce := make([]byte, stepUpNonceBytes)
	_, _ = rand.Read(nonce)
	mac, key, err := s.cfg.Keys.MAC(ctx, s.cfg.Workspace, stepUpLabel, StepUpMessage(binder, requestHash, nonce, exp))
	if err != nil {
		return nil, internal("step-up mac", err)
	}
	return append(binary.BigEndian.AppendUint32(nonce, key.Version), mac...), nil
}

// binder is what a step-up is bound to: the caller's web session, or its CLI token family. Only a human's own
// credentials may open or use one: a user's web session (chain = the user), a device token of the user's (chain =
// user, device), or the user's own top-level token from the code flow (chain = the user; `kelso login --admin`),
// whose holder made a fresh passkey assertion to get it and proves its DPoP key on every call; that family must have
// been minted for one of cfg.TopClients (kelso's own device-bound CLI), not any client the user consented to. Agent,
// app and other delegated tokens are refused; step-up exists so that a delegated or stolen token can't widen
// anything, and none of them hold a passkey.
func (s *Service) binder(p core.Principal) (string, error) {
	root := p.Root()
	if root.Kind() == ids.KindUser {
		switch {
		case p.WebSession != "" && p.ID == root && len(p.Chain.IDs) == 1:
			return p.WebSession, nil
		case p.WebSession == "" && p.Family != "" && p.ID.Kind() == ids.KindDevice && len(p.Chain.IDs) == 2:
			return string(p.Family), nil
		case p.WebSession == "" && p.Family != "" && p.ID == root && len(p.Chain.IDs) == 1 && p.Level == core.LevelTop && p.DPoP &&
			slices.Contains(s.cfg.TopClients, p.ClientID):
			return string(p.Family), nil
		}
	}
	return "", kelso.New(problem.InsufficientScope, "a passkey step-up is made from the user's own web session or CLI, not a delegated token")
}

// requester describes the principal that opened a step-up, for the browser page.
func requester(ch store.ConfirmChallenge) core.StepUpRequester {
	r := core.StepUpRequester{Principal: core.PrincipalID(deref(ch.PrincipalID)), Via: "cli"}
	r.Kind = r.Principal.Kind()
	if r.Kind == ids.KindUser && !strings.HasPrefix(deref(ch.SessionID), string(ids.PrefixFamily)) {
		r.Via = "web"
	}
	return r
}

// StepUpBinding is what a step-up challenge binds: the caller's binder, the canonical request and its hash, and the
// gateway-written summary (with the details the step-up's owner adds) the confirming page shows.
type StepUpBinding struct {
	Binder    string
	Canonical []byte
	Hash      [32]byte
	Summary   string
	Details   []string
}

// StepUpBind checks a step-up request for p (a human's own session or CLI, this workspace, request_hash the hash of
// the canonical request) and returns what its challenge binds, in either method.
func (s *Service) StepUpBind(ctx context.Context, p core.Principal, req core.StepUpRequest, requestHash [32]byte) (StepUpBinding, error) {
	if p.Workspace != s.cfg.Workspace {
		return StepUpBinding{}, kelso.New(problem.Unauthenticated, "")
	}
	bind, err := s.binder(p)
	if err != nil {
		return StepUpBinding{}, err
	}
	if req.Workspace != string(p.Workspace) {
		return StepUpBinding{}, kelso.New(problem.WorkspaceMismatch, "step-up request: workspace")
	}
	if err := exactBody(req); err != nil {
		return StepUpBinding{}, err
	}
	canonical, err := canonicalRequest(req)
	if err != nil {
		return StepUpBinding{}, err
	}
	if h := sha256Sum(canonical); subtle.ConstantTimeCompare(h[:], requestHash[:]) != 1 {
		return StepUpBinding{}, kelso.New(problem.InvalidInput, "request_hash is not the hash of request")
	}
	// The summary and its details are built from the bound request, as the challenge stores it: a write-only value
	// (a provider's client_secret) is its digest there, so neither the stored nor the logged summary holds it.
	var bound core.StepUpRequest
	if err := json.Unmarshal(canonical, &bound); err != nil {
		return StepUpBinding{}, internal("decode bound request", err)
	}
	summary, details, _, err := s.statement(ctx, p, bound)
	if err != nil {
		return StepUpBinding{}, err
	}
	return StepUpBinding{Binder: bind, Canonical: canonical, Hash: requestHash, Summary: summary, Details: details}, nil
}

// statement is what a step-up over the bound request shows and signs: the summary with every detail line, and the
// lines alone. The details are the fields describe shows whole, then what the request changes that only the
// gateway's state says (Config.StepUpDetails: a refresh's plan, a connection's fence, a loosening), which it also
// returns alone (derived).
func (s *Service) statement(ctx context.Context, p core.Principal, bound core.StepUpRequest) (summary string, details, derived []string, err error) {
	summary, details, err = describe(bound)
	if err != nil {
		return "", nil, nil, err
	}
	if s.cfg.StepUpDetails != nil {
		if derived, err = s.cfg.StepUpDetails(ctx, p, bound); err != nil {
			return "", nil, nil, err
		}
		details = append(details, derived...)
	}
	if len(details) > 0 {
		if summary, err = withDetails(summary, details); err != nil {
			return "", nil, nil, err
		}
	}
	return summary, details, derived, nil
}

// sameStatement refuses a step-up whose statement, worked out again now from the request the challenge bound, isn't the
// one the person confirmed: what the gateway's state derives for the request (a refresh's plan, a new connection's
// fence, a loosening) changed since, so applying it would apply something nobody saw. It returns the lines the
// gateway's state derived (statement), which the verified step-up hands to the change (core.VerifiedStepUpShown).
func (s *Service) sameStatement(ctx context.Context, p core.Principal, ch store.ConfirmChallenge) ([]string, error) {
	var bound core.StepUpRequest
	if err := json.Unmarshal(ch.BoundRequest, &bound); err != nil {
		return nil, internal("decode bound request", err)
	}
	now, _, derived, err := s.statement(ctx, p, bound)
	if err != nil {
		return nil, err
	}
	if ch.Summary == nil || subtle.ConstantTimeCompare([]byte(now), []byte(*ch.Summary)) != 1 {
		return nil, kelso.New(problem.Conflict, "what this confirmation shows has changed since it was confirmed; confirm again")
	}
	return derived, nil
}

// stepUpConnection adds the connection a confirmed or denied request is about, if any, to its entry's fields f, by which the
// connection's entries are found.
func stepUpConnection(f map[string]any, ch store.ConfirmChallenge) map[string]any {
	var bound core.StepUpRequest
	if json.Unmarshal(ch.BoundRequest, &bound) == nil && bound.Params["connection"] != "" {
		f["connection"] = bound.Params["connection"]
	}
	return f
}

// StepUpOptions implements core.PasskeyService.
func (s *Service) StepUpOptions(ctx context.Context, p core.Principal, req core.StepUpRequest, requestHash [32]byte) (core.WebAuthnOptions, error) {
	if p.Workspace != s.cfg.Workspace {
		return core.WebAuthnOptions{}, kelso.New(problem.Unauthenticated, "")
	}
	if _, err := s.binder(p); err != nil {
		return core.WebAuthnOptions{}, err
	}
	if err := s.requireMethod(ctx, core.UserID(p.Root()), core.ConfirmPasskey); err != nil {
		return core.WebAuthnOptions{}, err
	}
	b, err := s.StepUpBind(ctx, p, req, requestHash)
	if err != nil {
		return core.WebAuthnOptions{}, err
	}
	bind, canonical, summary, details := b.Binder, b.Canonical, b.Summary, b.Details
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return core.WebAuthnOptions{}, err
	}
	now := s.now()
	if err := s.issue(keyIssue+string(p.Root()), now); err != nil {
		return core.WebAuthnOptions{}, err
	}
	ttl := core.StepUpLifetime(p, req)
	exp := now.Add(ttl)
	ch, err := s.stepUpChallenge(ctx, bind, requestHash, exp)
	if err != nil {
		return core.WebAuthnOptions{}, err
	}
	user, leaf := string(p.Root()), string(p.ID)
	allow, err := s.allowList(ctx, user)
	if err != nil {
		return core.WebAuthnOptions{}, err
	}
	var opts core.WebAuthnOptions
	err = s.tx(ctx, func(q *store.Queries) error {
		row, err := q.ConfirmCreate(ctx, store.ConfirmCreateParams{
			WorkspaceID: s.wsp(), ID: ids.New(ids.PrefixConfirmChallenge), Purpose: purposeStepUp,
			Method: string(core.ConfirmPasskey), Challenge: ch, UserID: &user,
			SessionID: &bind, PrincipalID: &leaf, BoundHash: requestHash[:], BoundRequest: canonical,
			Summary: &summary, ExpiresAt: exp, Now: now,
		})
		if err != nil {
			return internal("create challenge", err)
		}
		pk, err := rp.RequestOptions(ch, allow, int(ttl/time.Millisecond))
		if err != nil {
			return internal("request options", err)
		}
		opts = core.WebAuthnOptions{ChallengeID: row.ID, PublicKey: pk, Details: details}
		_, err = q.ConfirmDeleteExpired(ctx, s.wsp(), now.Add(-CeremonyTTL), ownPurposes)
		return err
	})
	if err != nil {
		return core.WebAuthnOptions{}, err
	}
	return opts, nil
}

// allowList is the user's active passkeys that reach the workspace (through the PasskeyDirectory), as
// allowCredentials; conflict when there is none.
func (s *Service) allowList(ctx context.Context, user string) ([]webauthn.Descriptor, error) {
	pks, err := s.dir.forUser(ctx, s.cfg.Workspace, core.UserID(user))
	if err != nil && kelso.CodeOf(err) != problem.NotFound {
		return nil, err
	}
	if len(pks) == 0 {
		// The account's only passkeys may be waiting for their registration to reach the log.
		if pending, perr := s.dir.pendingFor(ctx, s.cfg.Workspace, core.UserID(user)); perr == nil && pending {
			return nil, errRegistrationPending
		}
		return nil, kelso.New(problem.Conflict, "no passkey is enrolled")
	}
	out := make([]webauthn.Descriptor, len(pks))
	for i, d := range pks {
		out[i] = webauthn.Descriptor{ID: d.row.CredentialID, Transports: d.row.Transports}
	}
	return out, nil
}

// passkeyOf finds, through the PasskeyDirectory, the passkey of an assertion: it must reach the workspace and belong
// to user's account. errRefused otherwise.
func (s *Service) passkeyOf(ctx context.Context, a webauthn.Assertion, user core.PrincipalID) (dirPasskey, error) {
	d, err := s.dir.credential(ctx, s.cfg.Workspace, a.CredentialID)
	pending := errors.Is(err, errRegistrationPending)
	if err != nil && !pending {
		if kelso.CodeOf(err) == problem.Internal {
			return dirPasskey{}, err
		}
		return dirPasskey{}, errRefused
	}
	if core.PrincipalID(d.rec.User) != user {
		return dirPasskey{}, errRefused
	}
	if pending {
		return dirPasskey{}, errRegistrationPending
	}
	return d, nil
}

// VerifyStepUp implements core.Authenticator. The step-up must have been issued to this caller (same leaf
// principal and binder; checked before anything is spent, so another caller can't burn it) for exactly this
// request hash, and the assertion must be made by one of the root user's passkeys. The challenge is spent first, in its
// own transaction, so a proof presented with the wrong request is used up too. On success the step-up is an audit entry
// with the gateway-written summary, the binder, expiry and the assertion.
func (s *Service) VerifyStepUp(ctx context.Context, p core.Principal, requestHash [32]byte, sa core.StepUpAssertion) error {
	stepUp := func(detail string) error { return kelso.New(problem.StepUpRequired, detail) }
	if sa.ChallengeID == "" || p.Workspace != s.cfg.Workspace || ids.Check(ids.PrefixConfirmChallenge, sa.ChallengeID) != nil {
		return stepUp("")
	}
	bind, err := s.binder(p)
	if err != nil {
		return err
	}
	// A method the settings don't take from this person (ADR-0027 §1: a passkey assertion in upstream mode, an
	// upstream confirmation in passkey mode, or under per_person by a person whose provider sign-in doesn't prove a
	// confirmation) is refused before anything is read or spent.
	upstreamForm := sa.Method == string(core.ConfirmUpstream)
	want := core.ConfirmPasskey
	if upstreamForm {
		want = core.ConfirmUpstream
	}
	if err := s.requireMethod(ctx, core.UserID(p.Root()), want); err != nil {
		return err
	}
	now := s.now()
	userKey := keyStepUp + string(p.Root())
	if err := s.limiter.check(userKey, now); err != nil {
		return err
	}
	if upstreamForm {
		return s.verifyUpstreamStepUp(ctx, p, bind, requestHash, sa.ChallengeID, userKey)
	}
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return err
	}
	var owned store.ConfirmChallenge
	err = s.tx(ctx, func(q *store.Queries) error {
		var err error
		owned, err = q.ConfirmGet(ctx, s.wsp(), sa.ChallengeID)
		return err
	})
	if store.IsNotFound(err) || (err == nil && (owned.Purpose != purposeStepUp || !sameStr(owned.SessionID, bind) ||
		!sameStr(owned.PrincipalID, string(p.ID)) || !sameStr(owned.UserID, string(p.Root())))) {
		return stepUp("the confirmation belongs to another session")
	}
	if err != nil {
		return internal("get challenge", err)
	}
	if owned.DeniedAt != nil {
		return kelso.New(problem.StepUpDenied, "")
	}
	ch, err := s.spendConfirm(ctx, sa.ChallengeID, purposeStepUp, now)
	if err != nil {
		if kelsoCode(err) == problem.Internal {
			return err
		}
		return stepUp("the confirmation expired or was used; confirm again")
	}
	if subtle.ConstantTimeCompare(ch.BoundHash, requestHash[:]) != 1 {
		return stepUp("the confirmation was for another request")
	}
	a := webauthn.Assertion{CredentialID: sa.CredentialID, AuthenticatorData: sa.AuthenticatorData,
		ClientDataJSON: sa.ClientDataJSON, Signature: sa.Signature}
	var reason, passkey string
	var upstreamErr, changed error
	var shown []string
	err = func() error {
		d, err := s.passkeyOf(ctx, a, p.Root())
		if err != nil {
			reason = "credential"
			return err
		}
		passkey = d.row.ID
		if err := s.verify(ctx, rp, ch.Challenge, a, d.row, now, true); err != nil {
			reason = string(webauthn.ReasonOf(err))
			return err
		}
		// An idp passkey follows the provider (upstreamPasskey), checked once the assertion is the passkey's, as at
		// sign-in; its answer is returned as is.
		if err := s.upstreamPasskey(ctx, s.cfg.Workspace, d.rec); err != nil {
			upstreamErr = err
			return err
		}
		// What the person confirmed must still be what the request does.
		if shown, err = s.sameStatement(ctx, p, ch); err != nil {
			changed = err
			return err
		}
		return s.tx(ctx, func(q *store.Queries) error {
			return s.audit(ctx, q, core.AuditAdmin, EventStepUp, stepUpConnection(map[string]any{
				"user": string(d.rec.User), "principal": string(p.ID), "binder": bind, "method": string(core.ConfirmPasskey),
				"passkey": d.row.ID, "summary": deref(ch.Summary),
				"request_hash": b64(requestHash[:]), "challenge_id": ch.ID, "expires_at": ch.ExpiresAt,
				"credential_id": b64(sa.CredentialID), "authenticator_data": b64(sa.AuthenticatorData),
				"client_data_json": b64(sa.ClientDataJSON), "signature": b64(sa.Signature),
			}, ch))
		})
	}()
	if err != nil {
		if kelsoCode(err) == problem.Internal || errors.Is(err, errRegistrationPending) || upstreamErr != nil || changed != nil {
			return err
		}
		_ = s.failed(ctx, core.ClientInfo{RemoteAddr: userKey}, reason, passkey, nil)
		return stepUp("the passkey confirmation was refused")
	}
	core.VerifiedStepUpShown(ctx, shown)
	return nil
}

// StepUpStatus implements core.PasskeyService.
func (s *Service) StepUpStatus(ctx context.Context, p core.Principal, challengeID string) (core.StepUpStatus, error) {
	notFound := kelso.New(problem.NotFound, "step-up")
	bind, err := s.binder(p)
	if err != nil || p.Workspace != s.cfg.Workspace || ids.Check(ids.PrefixConfirmChallenge, challengeID) != nil {
		return core.StepUpStatus{}, notFound
	}
	var ch store.ConfirmChallenge
	err = s.tx(ctx, func(q *store.Queries) error {
		var err error
		ch, err = q.ConfirmGet(ctx, s.wsp(), challengeID)
		return err
	})
	if store.IsNotFound(err) || (err == nil && (ch.Purpose != purposeStepUp || !sameStr(ch.PrincipalID, string(p.ID)) || !sameStr(ch.SessionID, bind))) {
		return core.StepUpStatus{}, notFound
	}
	if err != nil {
		return core.StepUpStatus{}, internal("get challenge", err)
	}
	if ch.DeniedAt != nil {
		return core.StepUpStatus{}, kelso.New(problem.StepUpDenied, "")
	}
	st := core.StepUpStatus{ChallengeID: ch.ID, Status: core.StepUpPending, Summary: deref(ch.Summary), ExpiresAt: ch.ExpiresAt}
	switch {
	case ch.UsedAt != nil:
		st.Status = core.StepUpConsumed
	case !s.now().Before(ch.ExpiresAt):
		st.Status = core.StepUpExpired
	case ch.Handoff != nil:
		var a core.StepUpAssertion
		if err := json.Unmarshal(ch.Handoff, &a); err != nil {
			return core.StepUpStatus{}, internal("decode hand-off", err)
		}
		st.Status, st.Assertion = core.StepUpCompleted, &a
	}
	return st, nil
}

// handOffChallenge returns a pending step-up the browser session p may complete or deny: same root user, unused,
// undenied, unexpired and not completed yet (no passkey hand-off deposited, not confirmed at the provider). not_found
// otherwise, so the page can't probe other users' challenges.
func (s *Service) handOffChallenge(ctx context.Context, q *store.Queries, p core.Principal, id string, now time.Time) (store.ConfirmChallenge, error) {
	notFound := kelso.New(problem.NotFound, "step-up")
	if p.WebSession == "" || p.ID != p.Root() || p.Workspace != s.cfg.Workspace || p.Root().Kind() != ids.KindUser ||
		ids.Check(ids.PrefixConfirmChallenge, id) != nil {
		return store.ConfirmChallenge{}, notFound
	}
	ch, err := q.ConfirmGet(ctx, s.wsp(), id)
	if store.IsNotFound(err) {
		return store.ConfirmChallenge{}, notFound
	}
	if err != nil {
		return store.ConfirmChallenge{}, internal("get challenge", err)
	}
	if ch.Purpose != purposeStepUp || !sameStr(ch.UserID, string(p.Root())) || ch.UsedAt != nil || ch.DeniedAt != nil || ch.Handoff != nil ||
		ch.ConfirmedAt != nil || !now.Before(ch.ExpiresAt) {
		return store.ConfirmChallenge{}, notFound
	}
	return ch, nil
}

// StepUpHandOff implements core.PasskeyService.
func (s *Service) StepUpHandOff(ctx context.Context, p core.Principal, challengeID string) (core.StepUpHandOff, error) {
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return core.StepUpHandOff{}, err
	}
	now := s.now()
	var ch store.ConfirmChallenge
	if err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		ch, err = s.handOffChallenge(ctx, q, p, challengeID, now)
		return err
	}); err != nil {
		return core.StepUpHandOff{}, err
	}
	// The passkey assertion the page asks for: over the challenge, or in the upstream method only the floor passkey
	// half's, over the challenge's own value. A plain upstream step-up asks for no passkey, so a user without one sees
	// the request and confirms it at the provider.
	method := core.ConfirmMethod(ch.Method)
	value := ch.Challenge
	switch {
	case method == core.ConfirmUpstream && ch.Floor:
		value = core.FloorStepUpValue(ch.ID, ch.BoundHash)
	case method == core.ConfirmUpstream:
		value = nil
	}
	pk := json.RawMessage(`{}`)
	if value != nil {
		allow, err := s.allowList(ctx, string(p.Root()))
		if err != nil {
			return core.StepUpHandOff{}, err
		}
		if pk, err = rp.RequestOptions(value, allow, int(ch.ExpiresAt.Sub(now)/time.Millisecond)); err != nil {
			return core.StepUpHandOff{}, internal("request options", err)
		}
	}
	var req core.StepUpRequest
	if err := json.Unmarshal(ch.BoundRequest, &req); err != nil {
		return core.StepUpHandOff{}, internal("decode bound request", err)
	}
	out := core.StepUpHandOff{ChallengeID: ch.ID, Summary: deref(ch.Summary), Request: req,
		RequestedBy: requester(ch), ExpiresAt: ch.ExpiresAt, Method: method, Floor: method == core.ConfirmUpstream && ch.Floor,
		Options: core.WebAuthnOptions{ChallengeID: ch.ID, PublicKey: pk}}
	copy(out.RequestHash[:], ch.BoundHash)
	return out, nil
}

// CompleteStepUpHandOff implements core.PasskeyService. The assertion is verified now (origin, RP ID, UV,
// signature, a passkey of the same user) without spending the counter, and kept for the creator; the creator's
// request consumes it through VerifyStepUp, which verifies it again and records the counter. Failures count
// against both the user and the client address.
func (s *Service) CompleteStepUpHandOff(ctx context.Context, p core.Principal, sa core.StepUpAssertion, c core.ClientInfo) error {
	now := s.now()
	userKey := core.ClientInfo{RemoteAddr: keyHandOff + string(p.Root())}
	for _, k := range []core.ClientInfo{c, userKey} {
		if err := s.limiter.check(k.RemoteAddr, now); err != nil {
			return err
		}
	}
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return err
	}
	a := webauthn.Assertion{CredentialID: sa.CredentialID, AuthenticatorData: sa.AuthenticatorData,
		ClientDataJSON: sa.ClientDataJSON, Signature: sa.Signature}
	deposit, err := json.Marshal(core.StepUpAssertion{ChallengeID: sa.ChallengeID, CredentialID: sa.CredentialID,
		AuthenticatorData: sa.AuthenticatorData, ClientDataJSON: sa.ClientDataJSON, Signature: sa.Signature})
	if err != nil {
		return internal("encode hand-off", err)
	}
	var reason, passkey string
	err = func() error {
		var ch store.ConfirmChallenge
		if err := s.tx(ctx, func(q *store.Queries) error {
			var err error
			ch, err = s.handOffChallenge(ctx, q, p, sa.ChallengeID, now)
			return err
		}); err != nil {
			return err
		}
		d, err := s.passkeyOf(ctx, a, p.Root())
		if err != nil {
			reason = "credential"
			return err
		}
		passkey = d.row.ID
		if err := s.verify(ctx, rp, ch.Challenge, a, d.row, now, false); err != nil {
			reason = string(webauthn.ReasonOf(err))
			return err
		}
		// The deposit re-checks the challenge's state (unused, undenied, unexpired, no hand-off yet) in its update.
		return s.tx(ctx, func(q *store.Queries) error {
			if _, err := q.ConfirmDepositHandoff(ctx, store.ConfirmDepositHandoffParams{Handoff: deposit, Now: now,
				WorkspaceID: s.wsp(), ID: ch.ID, Purpose: purposeStepUp, Method: string(core.ConfirmPasskey)}); store.IsNotFound(err) {
				return kelso.New(problem.Conflict, "the step-up was completed already")
			} else if err != nil {
				return internal("deposit hand-off", err)
			}
			return nil
		})
	}()
	switch kelsoCode(err) {
	case "", problem.Internal, problem.NotFound, problem.Conflict, problem.Transient: // transient: errRegistrationPending
		return err
	}
	s.limiter.fail(userKey.RemoteAddr, now)
	return s.failed(ctx, c, reason, passkey, nil)
}

// DenyStepUpHandOff implements core.PasskeyService: the challenge ends in the denied state (denied_at, store
// ConfirmDeny), in either confirmation method, and the denial is logged with what was asked, by whom and in which
// method. A denied upstream challenge is refused at its callback (replay) and its repeated request answers
// step_up_denied, as a passkey one does.
func (s *Service) DenyStepUpHandOff(ctx context.Context, p core.Principal, challengeID string, c core.ClientInfo) error {
	now := s.now()
	return s.tx(ctx, func(q *store.Queries) error {
		ch, err := s.handOffChallenge(ctx, q, p, challengeID, now)
		if err != nil {
			return err
		}
		if _, err := q.ConfirmDeny(ctx, now, s.wsp(), ch.ID, purposeStepUp); store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "step-up")
		} else if err != nil {
			return internal("deny hand-off", err)
		}
		by := requester(ch)
		return s.audit(ctx, q, core.AuditAdmin, EventStepUpDenied, stepUpConnection(map[string]any{
			"user": string(p.Root()), "session": p.WebSession, "challenge_id": ch.ID, "method": ch.Method, "summary": deref(ch.Summary),
			"request_hash": b64(ch.BoundHash), "requested_by": string(by.Principal), "via": by.Via,
			"remote_addr": c.RemoteAddr, "user_agent": c.UserAgent,
		}, ch))
	})
}

func sameStr(p *string, v string) bool { return p != nil && *p == v }

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }
