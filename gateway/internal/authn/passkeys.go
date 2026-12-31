package authn

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/webauthn"
	"viakelso.com/kelso/pkg/grant/jcs"
)

// PublicKey implements core.PasskeyKeys for approvals, through the PasskeyDirectory: the key of an active account
// passkey that reaches wsp, with the instance's RP ID and origin an assertion must carry. A removed or unknown
// credential, one that reaches another workspace only, or another workspace, is not_found.
func (s *Service) PublicKey(ctx context.Context, wsp core.WorkspaceID, credentialID []byte) (core.PasskeyKey, error) {
	if wsp != s.cfg.Workspace {
		return core.PasskeyKey{}, kelso.New(problem.NotFound, "passkey")
	}
	r, err := s.dir.Credential(ctx, wsp, credentialID)
	if err != nil {
		return core.PasskeyKey{}, err
	}
	return r.PasskeyKey, nil
}

// user returns the root user of a principal, or unauthenticated.
func (s *Service) user(p core.Principal) (string, error) {
	if p.Workspace != s.cfg.Workspace || p.Root().Kind() != ids.KindUser {
		return "", kelso.New(problem.Unauthenticated, "")
	}
	return string(p.Root()), nil
}

// ListPasskeys implements core.PasskeyService: the caller's account passkeys that reach this workspace. They are for the
// person, on the web or from a device: an app and an agent only act for them.
func (s *Service) ListPasskeys(ctx context.Context, p core.Principal) ([]core.Passkey, error) {
	user, err := s.user(p)
	if err != nil {
		return nil, err
	}
	if p.App != "" || p.Kind != ids.KindUser && p.Kind != ids.KindDevice {
		return nil, kelso.New(problem.InsufficientScope, "passkeys are shown to their person")
	}
	pks, err := s.dir.forUser(ctx, s.cfg.Workspace, core.UserID(user))
	if err != nil {
		if kelso.CodeOf(err) == problem.NotFound {
			return nil, kelso.New(problem.Unauthenticated, "")
		}
		return nil, err
	}
	out := make([]core.Passkey, len(pks))
	for i, d := range pks {
		pk := d.row
		out[i] = core.Passkey{ID: core.PasskeyID(pk.ID), Name: pk.Name, CreatedAt: pk.CreatedAt, LastUsedAt: pk.LastUsedAt,
			Transports: pk.Transports, CredentialID: pk.CredentialID}
	}
	return out, nil
}

// AddPasskeyOptions implements core.PasskeyService. Only a user's own web session may register a passkey; the
// ceremony is the session's account's.
func (s *Service) AddPasskeyOptions(ctx context.Context, p core.Principal) (core.WebAuthnOptions, error) {
	user, err := s.user(p)
	if err != nil {
		return core.WebAuthnOptions{}, err
	}
	if p.WebSession == "" || string(p.ID) != user {
		return core.WebAuthnOptions{}, kelso.New(problem.Unauthenticated, "a web session is needed")
	}
	if g := s.cfg.RegistrationGate; g != nil {
		held, err := g.Allow(ctx, p)
		if err != nil {
			return core.WebAuthnOptions{}, err
		}
		if held != nil {
			return core.WebAuthnOptions{}, &core.HeldError{Approval: *held}
		}
	}
	sess, err := s.session(ctx, p)
	if err != nil {
		return core.WebAuthnOptions{}, err
	}
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return core.WebAuthnOptions{}, err
	}
	var u store.User
	if err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		u, err = q.GetUser(ctx, s.wsp(), user)
		return err
	}); err != nil {
		return core.WebAuthnOptions{}, internal("get user", err)
	}
	if u.AccountID == nil || *u.AccountID != sess.AccountID {
		return core.WebAuthnOptions{}, kelso.New(problem.Unauthenticated, "a web session is needed")
	}
	now := s.now()
	var opts core.WebAuthnOptions
	err = s.itx(ctx, func(q *identitydb.Queries) error {
		pks, err := q.ListAccountPasskeys(ctx, sess.AccountID)
		if err != nil {
			return internal("list passkeys", err)
		}
		exclude := make([]webauthn.Descriptor, len(pks))
		for i, pk := range pks {
			exclude[i] = webauthn.Descriptor{ID: pk.CredentialID, Transports: pk.Transports}
		}
		ch := webauthn.NewChallenge()
		row, err := q.CreateCeremony(ctx, identitydb.CreateCeremonyParams{
			ID: ids.New(ids.PrefixChallenge), Kind: kindRegister, Challenge: ch, AccountID: &sess.AccountID,
			SessionID: &sess.ID, ExpiresAt: now.Add(CeremonyTTL), Now: now,
		})
		if err != nil {
			return internal("create ceremony", err)
		}
		display := u.DisplayName
		if display == "" {
			display = u.Handle
		}
		pk, err := rp.CreationOptions(ch, webauthn.User{Handle: []byte(sess.AccountID), Name: u.Handle, DisplayName: display}, exclude, ceremonyTimeoutMS)
		if err != nil {
			return internal("creation options", err)
		}
		opts = core.WebAuthnOptions{ChallengeID: row.ID, PublicKey: pk}
		return nil
	})
	return opts, err
}

// provenanceOf is the provenance a passkey registered from session gets (29 Passkey provenance): 'account' from a
// session an account passkey admitted; 'idp' for the workspace whose provider (or idp passkey) alone admitted it.
func provenanceOf(sess identitydb.GetSessionByIDRow, wsp core.WorkspaceID) (core.PasskeyProvenance, core.WorkspaceID, bool) {
	switch {
	case sess.PasskeyProvenance != nil && *sess.PasskeyProvenance == string(core.ProvenanceAccount):
		return core.ProvenanceAccount, "", true
	case sess.PasskeyProvenance != nil && *sess.PasskeyProvenance == string(core.ProvenanceIdP) && sess.PasskeyIdpWorkspace != nil:
		return core.ProvenanceIdP, core.WorkspaceID(*sess.PasskeyIdpWorkspace), true
	case sess.PasskeyProvenance == nil && sess.Method == "idp":
		return core.ProvenanceIdP, wsp, true
	}
	return "", "", false
}

// Routes whose step-up the service checks itself.
const (
	routeAddPasskey    = "/v1/me/passkeys"           // #nosec G101 -- a route template, not a credential
	routeRemovePasskey = "/v1/me/passkeys/{passkey}" // #nosec G101 -- a route template, not a credential
)

// ownStepUp verifies and spends the step-up of one of this service's own widening operations: su.Request must be
// method and route with exactly params, and same must accept its body; then the assertion must be bound to that
// request's hash (VerifyStepUp). A missing or mismatched step-up is step_up_required.
func (s *Service) ownStepUp(ctx context.Context, p core.Principal, su core.StepUp, method, route string,
	params map[string]string, same func(body json.RawMessage) bool) error {
	r := su.Request
	if su.Assertion.ChallengeID == "" || r.Method != method || r.Route != route || len(r.Params) != len(params) || !same(r.Body) {
		return kelso.New(problem.StepUpRequired, "")
	}
	for k, v := range params {
		if got, ok := r.Params[k]; !ok || got != v {
			return kelso.New(problem.StepUpRequired, "")
		}
	}
	h, err := StepUpRequestHash(r)
	if err != nil {
		return kelso.New(problem.StepUpRequired, "")
	}
	return s.VerifyStepUp(ctx, p, h, su.Assertion)
}

// sameJSON reports whether a and b are the same JSON value (equal canonical forms).
func sameJSON(a, b []byte) bool {
	ca, err := jcs.Canonicalize(a)
	if err != nil {
		return false
	}
	cb, err := jcs.Canonicalize(b)
	return err == nil && bytes.Equal(ca, cb)
}

// AddPasskey implements core.PasskeyService. su must be the step-up of POST /v1/me/passkeys with resp as its body;
// it is verified and spent before the registration is looked at. The passkey's provenance follows the session
// (provenanceOf).
func (s *Service) AddPasskey(ctx context.Context, p core.Principal, resp core.WebAuthnResponse, su core.StepUp) (core.Passkey, error) {
	if _, err := s.user(p); err != nil {
		return core.Passkey{}, err
	}
	name, ok := passkeyName(resp.Name)
	if !ok {
		return core.Passkey{}, kelso.New(problem.InvalidInput, "name")
	}
	err := s.ownStepUp(ctx, p, su, http.MethodPost, routeAddPasskey, nil, func(body json.RawMessage) bool {
		var b core.WebAuthnResponse
		return json.Unmarshal(body, &b) == nil && b.ChallengeID == resp.ChallengeID && b.Name == resp.Name &&
			sameJSON(b.Credential, resp.Credential)
	})
	if err != nil {
		return core.Passkey{}, err
	}
	sess, err := s.session(ctx, p)
	if err != nil {
		return core.Passkey{}, err
	}
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return core.Passkey{}, err
	}
	now := s.now()
	ch, err := s.consume(ctx, resp.ChallengeID, kindRegister, now)
	if err != nil || ch.EnrolCodeID != nil || !sameStr(ch.SessionID, sess.ID) || !sameStr(ch.AccountID, sess.AccountID) {
		if kelsoCode(err) == problem.Internal {
			return core.Passkey{}, err
		}
		return core.Passkey{}, refusedErr()
	}
	cred, err := rp.VerifyRegistration(ch.Challenge, resp.Credential)
	if err != nil {
		return core.Passkey{}, refusedErr()
	}
	prov, idpWsp, ok := provenanceOf(sess, s.cfg.Workspace)
	if !ok {
		return core.Passkey{}, refusedErr()
	}
	// The gate again, as the registration finishes: a first passkey under floor_passkey uses its approved allowance
	// here, once. It is used before the passkey is stored, in the workspace's database; a registration that then fails
	// needs another approval (fail closed).
	if g := s.cfg.RegistrationGate; g != nil {
		if err := g.Consume(ctx, p, core.ConfirmChallengeID(su.Assertion.ChallengeID)); err != nil {
			return core.Passkey{}, err
		}
	}
	pk, err := s.register(ctx, rp, registration{account: sess.AccountID, name: name, cred: cred, provenance: prov,
		idpWorkspace: idpWsp, via: "add", session: sess.ID}, now, nil)
	if err != nil {
		return core.Passkey{}, err
	}
	return core.Passkey{ID: core.PasskeyID(pk.ID), Name: pk.Name, CreatedAt: pk.CreatedAt, Transports: pk.Transports}, nil
}

// RemovePasskey implements core.PasskeyService. su must be the step-up of DELETE /v1/me/passkeys/{id} (no body);
// it is verified and spent first. The passkey must be one of the session's account's that reach this workspace, and
// in every workspace it reaches where the account is an active member another must stay that reaches it
// (lastPasskey); the sessions it admitted end.
func (s *Service) RemovePasskey(ctx context.Context, p core.Principal, id core.PasskeyID, su core.StepUp) error {
	user, err := s.user(p)
	if err != nil {
		return err
	}
	if ids.Check(ids.PrefixPasskey, string(id)) != nil {
		return kelso.New(problem.NotFound, "passkey")
	}
	err = s.ownStepUp(ctx, p, su, http.MethodDelete, routeRemovePasskey, map[string]string{"passkey": string(id)},
		func(body json.RawMessage) bool { b := bytes.TrimSpace(body); return len(b) == 0 || string(b) == "null" })
	if err != nil {
		return err
	}
	account, err := s.dir.accountOf(ctx, s.cfg.Workspace, core.UserID(user))
	if err != nil {
		if kelso.CodeOf(err) == problem.NotFound {
			return kelso.New(problem.Unauthenticated, "")
		}
		return err
	}
	now := s.now()
	return s.itxAudited(ctx, func(q *identitydb.Queries, ob *outbox) error {
		// One removal of the account's passkeys at a time: two at once would each see the other's passkey left.
		if _, err := q.LockAccount(ctx, account); err != nil {
			return internal("lock account", err)
		}
		pk, err := q.GetAccountPasskey(ctx, string(id))
		if store.IsNotFound(err) || (err == nil && (pk.AccountID != account || pk.RemovedAt != nil || !reaches(pk, s.cfg.Workspace))) {
			return kelso.New(problem.NotFound, "passkey")
		}
		if err != nil {
			return internal("get passkey", err)
		}
		if err := lastPasskey(ctx, q, account, pk, s.cfg.Workspace); err != nil {
			return err
		}
		if _, err := q.RemoveAccountPasskey(ctx, now, pk.ID, account); err != nil {
			return internal("remove passkey", err)
		}
		ended, err := q.RevokePasskeySessions(ctx, now, pk.ID, endRemoved)
		if err != nil {
			return internal("revoke sessions", err)
		}
		// passkey.removed in this workspace, account.passkey_removed in every workspace the account is a member of
		// (29 Account events in workspace logs), through the outbox.
		ms, err := q.ListActiveMemberships(ctx, account)
		if err != nil {
			return internal("list memberships", err)
		}
		for _, m := range ms {
			wsp := core.WorkspaceID(m.WorkspaceID)
			if wsp == s.cfg.Workspace {
				if err := s.enqueue(ctx, q, ob, core.AuditEntry{Workspace: wsp, Kind: core.AuditAuth, Event: EventPasskeyRemoved,
					Time: now, Fields: map[string]any{"user": user, "passkey": string(id), "sessions_ended": ended}}); err != nil {
					return err
				}
			}
			if err := s.enqueue(ctx, q, ob, core.AuditEntry{Workspace: wsp, Kind: core.AuditAuth,
				Event: audit.EventAccountPasskeyRemoved, Time: now, Fields: map[string]any{"user": m.UserID}}); err != nil {
				return err
			}
		}
		return nil
	})
}

// lastPasskey refuses (conflict) the removal of pk when it is the last active passkey of account reaching one of the
// workspaces pk reaches: wsp, and every workspace where the account is an active member (29 Passkey provenance: an
// account passkey reaches them all, an idp passkey its own workspace only). Run with the account locked.
func lastPasskey(ctx context.Context, q *identitydb.Queries, account string, pk identitydb.AccountPasskey, wsp core.WorkspaceID) error {
	ms, err := q.ListActiveMemberships(ctx, account)
	if err != nil {
		return internal("list memberships", err)
	}
	spaces := []core.WorkspaceID{wsp}
	for _, m := range ms {
		if w := core.WorkspaceID(m.WorkspaceID); w != wsp {
			spaces = append(spaces, w)
		}
	}
	for _, w := range spaces {
		if !reaches(pk, w) {
			continue
		}
		left, err := q.ListReachingPasskeys(ctx, account, string(w))
		if err != nil {
			return internal("list passkeys", err)
		}
		others := 0
		for _, o := range left {
			if o.ID != pk.ID {
				others++
			}
		}
		if others == 0 {
			if w == wsp {
				return kelso.New(problem.Conflict, "the last passkey can't be removed; add another first")
			}
			return kelso.New(problem.Conflict, "this passkey is the last one into another workspace of your account; add another first")
		}
	}
	return nil
}
