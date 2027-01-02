package authn

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/webauthn"
)

// Ceremony kinds (webauthn_ceremonies.kind, identity side). Step-ups are confirmation challenges (purposeStepUp).
const (
	kindRegister = "register"
	kindSignIn   = "sign_in"
)

// Audit events of this package (12 What is logged: auth, admin).
const (
	EventPasskeyRegistered = "passkey.registered"
	EventPasskeyRemoved    = "passkey.removed"
	EventEnrolCodeCreated  = "enrol_code.created"
	EventSignIn            = "sign_in"
	EventSignOut           = "sign_out"
	EventAssertionFailed   = "assertion.failed"
	EventStepUp            = "step_up"
	EventStepUpDenied      = "stepup.denied"
)

// enrolCodeEncoding is RFC 4648 base32 without padding: 8 characters carry 40 random bits (05 Tokens: enrol code,
// 8 × base32). With a 10-minute life, single use and the failure limit, guessing is hopeless.
var enrolCodeEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewEnrolCode creates a single-use 10-minute enrol code for the account of user (first run: the owner; recovery: a
// person who lost their passkeys, 29 Recovery) and retires the user's earlier codes. The code is a row of the
// workspace the member belongs to, with its locator on the identity side (credential_locators, kind enrol_code),
// written after it. `kelso-gateway init` and `kelso-gateway admin enrol-code` print it on the host; host access is
// the root of trust. The code is returned once and stored as SHA-256. user must be an active member with an account.
func (s *Service) NewEnrolCode(ctx context.Context, user core.UserID) (code string, expires time.Time, err error) {
	if ids.Check(ids.PrefixUser, string(user)) != nil {
		return "", time.Time{}, kelso.New(problem.InvalidInput, "user")
	}
	if _, err := s.dir.accountOf(ctx, s.cfg.Workspace, user); err != nil {
		return "", time.Time{}, err
	}
	raw := make([]byte, 5)
	_, _ = rand.Read(raw)
	plain := enrolCodeEncoding.EncodeToString(raw)
	now := s.now()
	expires = now.Add(EnrolCodeTTL)
	var id string
	err = s.tx(ctx, func(q *store.Queries) error {
		u, err := q.GetUser(ctx, s.wsp(), string(user))
		if store.IsNotFound(err) || (err == nil && u.Status != core.UserActive) {
			return kelso.New(problem.NotFound, "user")
		}
		if err != nil {
			return internal("get user", err)
		}
		uid := string(user)
		if _, err := q.RetireEnrolCodes(ctx, now, s.wsp(), uid); err != nil {
			return internal("retire enrol codes", err)
		}
		c, err := q.CreateEnrolCode(ctx, store.CreateEnrolCodeParams{
			WorkspaceID: s.wsp(), ID: ids.New(ids.PrefixEnrolCode), SecretHash: sha([]byte(plain)), UserID: &uid,
			ExpiresAt: expires, Now: now,
		})
		if err != nil {
			return internal("create enrol code", err)
		}
		id = c.ID
		return s.audit(ctx, q, core.AuditAuth, EventEnrolCodeCreated, map[string]any{
			"user": uid, "enrol_code": c.ID, "expires_at": expires,
		})
	})
	if err != nil {
		return "", time.Time{}, err
	}
	if err := s.cfg.Identity.AddLocator(ctx, store.LocatorEnrolCode, id, s.cfg.Workspace, &expires); err != nil {
		return "", time.Time{}, internal("enrol code locator", err)
	}
	return plain[:4] + "-" + plain[4:], expires, nil
}

// RecoveryTarget is what spending an enrol code for an account replaces: shown by admin enrol-code before it
// issues the code, so the operator sees whose account it is for and what it ends.
type RecoveryTarget struct {
	User       core.UserID // the account's member in this workspace
	Account    string
	Handle     string
	Name       string // the member's display name
	Passkeys   int64  // the account's passkeys, every one removed when the code is spent
	Sessions   int64  // its live web sessions, every one ended; 0 without passkeys (a first enrolment ends none)
	Workspaces int    // the workspaces it is an active member of, where it loses them
}

// RecoveryTarget returns what an enrol code for user's account would replace; not_found for a user without an
// account or not an active member here.
func (s *Service) RecoveryTarget(ctx context.Context, user core.UserID) (RecoveryTarget, error) {
	if ids.Check(ids.PrefixUser, string(user)) != nil {
		return RecoveryTarget{}, kelso.New(problem.InvalidInput, "user")
	}
	account, err := s.dir.accountOf(ctx, s.cfg.Workspace, user)
	if err != nil {
		return RecoveryTarget{}, err
	}
	t := RecoveryTarget{User: user, Account: account}
	if err := s.tx(ctx, func(q *store.Queries) error {
		u, err := q.GetUser(ctx, s.wsp(), string(user))
		if store.IsNotFound(err) || (err == nil && u.Status != core.UserActive) {
			return kelso.New(problem.NotFound, "user")
		}
		if err != nil {
			return internal("get user", err)
		}
		t.Handle, t.Name = u.Handle, u.DisplayName
		return nil
	}); err != nil {
		return RecoveryTarget{}, err
	}
	now := s.now()
	err = s.itx(ctx, func(q *identitydb.Queries) error {
		var err error
		if t.Passkeys, err = q.CountAccountPasskeys(ctx, t.Account); err != nil {
			return internal("count passkeys", err)
		}
		// A recovery ends the account's sessions only when it removes passkeys (register).
		if t.Passkeys > 0 {
			if t.Sessions, err = q.CountAccountSessions(ctx, t.Account, now); err != nil {
				return internal("count sessions", err)
			}
		}
		ms, err := q.ListActiveMemberships(ctx, t.Account)
		if err != nil {
			return internal("list memberships", err)
		}
		t.Workspaces = len(ms)
		return nil
	})
	return t, err
}

// ResolveAccount finds the member an enrol code is for (`kelso-gateway admin enrol-code --account`): by the handle
// of a membership in the workspace, or by an e-mail address, the account's (account_emails) or else the
// membership's (users.email). The member must be active, with an account, on both membership sides. not_found when
// nobody matches; conflict when several do.
func (s *Service) ResolveAccount(ctx context.Context, handleOrEmail string) (core.UserID, error) {
	who := strings.TrimSpace(handleOrEmail)
	if who == "" || !text(who, 1, 320) {
		return "", kelso.New(problem.InvalidInput, "account: a handle or an e-mail address")
	}
	var users []core.UserID
	if local, domain, ok := strings.Cut(who, "@"); ok {
		var accounts []identitydb.Account
		if err := s.itx(ctx, func(q *identitydb.Queries) error {
			var err error
			accounts, err = q.GetActiveAccountByEmail(ctx, local+"@"+strings.ToLower(domain))
			return err
		}); err != nil {
			return "", internal("find account", err)
		}
		for _, a := range accounts {
			u, err := s.dir.member(ctx, a.ID, s.cfg.Workspace)
			switch {
			case err == nil:
				users = append(users, u)
			case !refusedMembership(err):
				return "", err
			}
		}
		if len(users) == 0 {
			if err := s.tx(ctx, func(q *store.Queries) error {
				rows, err := q.GetActiveUserByEmail(ctx, s.wsp(), who)
				for _, r := range rows {
					users = append(users, core.UserID(r.ID))
				}
				return err
			}); err != nil {
				return "", internal("find user", err)
			}
		}
	} else {
		err := s.tx(ctx, func(q *store.Queries) error {
			u, err := q.GetUserByHandle(ctx, s.wsp(), who)
			if err == nil {
				users = append(users, core.UserID(u.ID))
			}
			return err
		})
		if err != nil && !store.IsNotFound(err) {
			return "", internal("find user", err)
		}
	}
	switch len(users) {
	case 0:
		return "", kelso.New(problem.NotFound, "account")
	case 1:
	default:
		return "", kelso.New(problem.Conflict, "several members match; name one by its handle")
	}
	if _, err := s.dir.accountOf(ctx, s.cfg.Workspace, users[0]); kelso.CodeOf(err) == problem.NotFound {
		return "", kelso.New(problem.NotFound, "account: an active member with an account")
	} else if err != nil {
		return "", err
	}
	return users[0], nil
}

// normaliseEnrolCode accepts the code as printed, in any case, with spaces or dashes.
func normaliseEnrolCode(c string) (string, bool) {
	if len(c) > 32 {
		return "", false
	}
	c = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(c))
	if len(c) != 8 {
		return "", false
	}
	if _, err := enrolCodeEncoding.DecodeString(c); err != nil {
		return "", false
	}
	return c, true
}

// EnrolOptions implements core.PasskeyService. The code names a member with an account; the registration ceremony
// is the account's (webauthn_ceremonies), and the WebAuthn user handle is the account id.
func (s *Service) EnrolOptions(ctx context.Context, req core.EnrolRequest, c core.ClientInfo) (core.WebAuthnOptions, error) {
	now := s.now()
	if err := s.limiter.check(c.RemoteAddr, now); err != nil {
		return core.WebAuthnOptions{}, err
	}
	if !text(req.DisplayName, 0, maxNameLen) {
		return core.WebAuthnOptions{}, kelso.New(problem.InvalidInput, "display_name")
	}
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return core.WebAuthnOptions{}, err
	}
	code, ok := normaliseEnrolCode(req.Code)
	if !ok {
		return core.WebAuthnOptions{}, s.failed(ctx, c, "enrol_code", "", nil)
	}
	var u store.User
	var codeID string
	err = s.tx(ctx, func(q *store.Queries) error {
		ec, err := q.ConsumeEnrolCode(ctx, now, s.wsp(), sha([]byte(code)))
		if store.IsNotFound(err) || (err == nil && ec.UserID == nil) {
			return errRefused
		}
		if err != nil {
			return internal("consume enrol code", err)
		}
		u, err = q.GetUser(ctx, s.wsp(), *ec.UserID)
		if err != nil || u.Status != core.UserActive || u.AccountID == nil {
			return errRefused
		}
		codeID = ec.ID
		// Only a name that is missing: a recovery changes none.
		typed := strings.TrimSpace(req.DisplayName)
		if typed == "" || u.DisplayName != "" {
			return nil
		}
		if _, err := q.TeamSetDisplayName(ctx, typed, now, s.wsp(), u.ID); err != nil {
			return internal("store display name", err)
		}
		return s.audit(ctx, q, core.AuditAdmin, audit.EventUserRoleChanged,
			map[string]any{"user": u.ID, "display_name": typed, "previous_display_name": ""})
	})
	if errors.Is(err, errRefused) {
		return core.WebAuthnOptions{}, s.failed(ctx, c, "enrol_code", "", nil)
	}
	if err != nil {
		return core.WebAuthnOptions{}, internal("enrol options", err)
	}
	account := *u.AccountID
	display := req.DisplayName
	if display == "" {
		display = u.DisplayName
	}
	if display == "" {
		display = u.Handle
	}
	var opts core.WebAuthnOptions
	err = s.itx(ctx, func(q *identitydb.Queries) error {
		a, err := q.GetAccount(ctx, account)
		if store.IsNotFound(err) || (err == nil && a.Status != "active") {
			return errRefused
		}
		if err != nil {
			return internal("get account", err)
		}
		if _, err := q.DeleteCredentialLocator(ctx, string(store.LocatorEnrolCode), codeID); err != nil {
			return internal("delete locator", err)
		}
		// Recovery replaces every passkey, so nothing is excluded: the person may enrol the same authenticator again.
		ch := webauthn.NewChallenge()
		row, err := q.CreateCeremony(ctx, identitydb.CreateCeremonyParams{
			ID: ids.New(ids.PrefixChallenge), Kind: kindRegister, Challenge: ch, AccountID: &account, EnrolCodeID: &codeID,
			ExpiresAt: now.Add(CeremonyTTL), Now: now,
		})
		if err != nil {
			return internal("create ceremony", err)
		}
		pk, err := rp.CreationOptions(ch, webauthn.User{Handle: []byte(account), Name: u.Handle, DisplayName: display}, nil, ceremonyTimeoutMS)
		if err != nil {
			return internal("creation options", err)
		}
		opts = core.WebAuthnOptions{ChallengeID: row.ID, PublicKey: pk}
		_, err = q.SweepCeremonies(ctx, now.Add(-CeremonyTTL))
		return err
	})
	if errors.Is(err, errRefused) {
		return core.WebAuthnOptions{}, s.failed(ctx, c, "enrol_code", "", nil)
	}
	if err != nil {
		return core.WebAuthnOptions{}, internal("enrol options", err)
	}
	return opts, nil
}

// errRefused marks a refusal inside a transaction; it never leaves the package.
var errRefused = kelso.New(problem.Unauthenticated, "refused")

// EnrolComplete implements core.PasskeyService: the new passkey's provenance is 'account' (29 Passkey provenance:
// registered with an enrol code). An account that had passkeys is being recovered: the old passkeys and sessions stop
// working (account.recovered).
func (s *Service) EnrolComplete(ctx context.Context, resp core.WebAuthnResponse, c core.ClientInfo) (core.SignedIn, error) {
	now := s.now()
	if err := s.limiter.check(c.RemoteAddr, now); err != nil {
		return core.SignedIn{}, err
	}
	name, ok := passkeyName(resp.Name)
	if !ok {
		return core.SignedIn{}, kelso.New(problem.InvalidInput, "name")
	}
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return core.SignedIn{}, err
	}
	// The DPoP proof first: a proof refused for a stale or missing server nonce (use_dpop_nonce) is retried by the
	// browser with the same ceremony, so it must not spend the single-use challenge.
	jkt, err := s.bindKey(ctx, rp, c, pathEnrol)
	if err != nil {
		return core.SignedIn{}, err
	}
	ch, err := s.consume(ctx, resp.ChallengeID, kindRegister, now)
	if err != nil || ch.EnrolCodeID == nil || ch.AccountID == nil {
		return core.SignedIn{}, s.failed(ctx, c, "challenge", "", err)
	}
	cred, err := rp.VerifyRegistration(ch.Challenge, resp.Credential)
	if err != nil {
		return core.SignedIn{}, s.failed(ctx, c, string(webauthn.ReasonOf(err)), "", err)
	}
	account := *ch.AccountID
	user, err := s.dir.member(ctx, account, s.cfg.Workspace)
	if refusedMembership(err) {
		return core.SignedIn{}, s.failed(ctx, c, "user", "", nil)
	}
	if err != nil {
		return core.SignedIn{}, err
	}
	var ns newSession
	_, err = s.register(ctx, rp, registration{account: account, name: name, cred: cred, provenance: core.ProvenanceAccount,
		via: "enrol", recovery: true, enrolCode: *ch.EnrolCodeID}, now,
		func(q *identitydb.Queries, pk identitydb.AccountPasskey) error {
			var err error
			ns, err = s.createSession(ctx, q, account, &pk.ID, jkt, now)
			return err
		})
	if err != nil {
		return core.SignedIn{}, err
	}
	return s.signedIn(ctx, ns, user, jkt != nil)
}

// registration is a verified credential to store as one of an account's passkeys.
type registration struct {
	account    string
	name       string
	cred       webauthn.Credential
	provenance core.PasskeyProvenance
	// idpWorkspace is the one workspace an idp passkey reaches.
	idpWorkspace core.WorkspaceID
	via          string // enrol or add
	// recovery: an account that has passkeys loses them and its sessions (an enrol code, 29 Recovery).
	recovery  bool
	enrolCode string
	// session is the web session adding the passkey (via add); it must still be live when the passkey is stored.
	session string
}

// reaches reports whether the passkey being registered reaches wsp.
func (r registration) reaches(wsp core.WorkspaceID) bool {
	return r.provenance == core.ProvenanceAccount || r.idpWorkspace == wsp
}

// register stores a verified credential as one of the account's passkeys, in one identity transaction with the
// account locked: what a recovery replaces is removed (the account's passkeys and, with them, its sessions), the
// passkey is inserted, then (the enrolment's session) runs, and the audit entries go to the outbox (29 Account
// events in workspace logs): passkey.registered, with the public key approval evidence rests on (12) and the
// account and provenance, in every workspace the passkey reaches, and account.recovered (what this transaction
// ended) and account.passkey_added in every workspace the account is an active member of. They reach the logs once
// the transaction commits, and none does if it rolls back. A passkey added from a session (r.session) needs that
// session live once the account is locked, so a recovery that ended it meanwhile refuses the registration. A
// credential id seen before on the instance, removed or not, is refused: a pk_ id names one key for good.
func (s *Service) register(ctx context.Context, rp webauthn.RelyingParty, r registration, now time.Time,
	then func(q *identitydb.Queries, pk identitydb.AccountPasskey) error) (identitydb.AccountPasskey, error) {
	dup := kelso.New(problem.Conflict, "this passkey was registered before; create a new one")
	id := ids.New(ids.PrefixPasskey)
	var pk identitydb.AccountPasskey
	err := s.itxAudited(ctx, func(q *identitydb.Queries, ob *outbox) error {
		// One change of the account's passkeys at a time (RemovePasskey and sign-in take the same lock first).
		if _, err := q.LockAccount(ctx, r.account); err != nil {
			return internal("lock account", err)
		}
		if r.session != "" {
			sess, err := q.GetSessionByID(ctx, s.wsp(), r.session)
			if store.IsNotFound(err) || (err == nil && !inForce(sess, now)) {
				return refusedErr()
			}
			if err != nil {
				return internal("get session", err)
			}
		}
		_, err := q.GetAccountPasskeyByCredential(ctx, r.cred.ID)
		switch {
		case err == nil:
			return dup
		case !store.IsNotFound(err):
			return internal("get passkey", err)
		}
		var removed, ended int64
		if r.recovery {
			if removed, err = q.RemoveAccountPasskeys(ctx, now, r.account); err != nil {
				return internal("remove passkeys", err)
			}
			if removed > 0 {
				if ended, err = q.RevokeAccountSessions(ctx, now, r.account, endRecovered); err != nil {
					return internal("revoke sessions", err)
				}
			}
		}
		var idp *string
		if r.provenance == core.ProvenanceIdP {
			w := string(r.idpWorkspace)
			idp = &w
		}
		pk, err = q.InsertAccountPasskey(ctx, identitydb.InsertAccountPasskeyParams{
			ID: id, AccountID: r.account, CredentialID: r.cred.ID, PublicKey: r.cred.PublicKey, Alg: r.cred.Alg,
			SignCount: int64(r.cred.SignCount), Transports: nonNil(r.cred.Transports), Aaguid: r.cred.AAGUID,
			BackupEligible: r.cred.BackupEligible, BackupState: r.cred.BackupState, Name: r.name,
			Provenance: string(r.provenance), IdpWorkspace: idp, Now: now,
		})
		if store.IsUniqueViolation(err) {
			return dup
		}
		if err != nil {
			return internal("create passkey", err)
		}
		if then != nil {
			if err := then(q, pk); err != nil {
				return err
			}
		}
		ms, err := q.ListActiveMemberships(ctx, r.account)
		if err != nil {
			return internal("list memberships", err)
		}
		for _, m := range ms {
			wsp, user := core.WorkspaceID(m.WorkspaceID), core.UserID(m.UserID)
			if removed > 0 {
				if err := s.enqueue(ctx, q, ob, core.AuditEntry{Workspace: wsp, Kind: core.AuditAuth,
					Event: audit.EventAccountRecovered, Time: now,
					Fields: map[string]any{"user": string(user), "passkeys_removed": removed, "sessions_ended": ended}}); err != nil {
					return err
				}
			}
			if r.reaches(wsp) {
				// The fields tlog.VerifyApprovalBundle reads to check approvals offline come from the audit package's
				// constructor, so producer and verifier can't drift apart; the rest describe the registration.
				e := audit.PasskeyRegistered(wsp, user, r.cred.ID, r.cred.PublicKey, int(r.cred.Alg), rp.ID, rp.Origin, now)
				for k, v := range map[string]any{"passkey": id, "name": r.name, "via": r.via, "aaguid": b64(r.cred.AAGUID),
					"backup_eligible": r.cred.BackupEligible, "backup_state": r.cred.BackupState, "account": r.account,
					"provenance": string(r.provenance)} {
					e.Fields[k] = v
				}
				if r.enrolCode != "" && wsp == s.cfg.Workspace {
					e.Fields["enrol_code"] = r.enrolCode
				}
				if err := s.enqueue(ctx, q, ob, e); err != nil {
					return err
				}
			}
			if err := s.enqueue(ctx, q, ob, core.AuditEntry{Workspace: wsp, Kind: core.AuditAuth,
				Event: audit.EventAccountPasskeyAdded, Time: now, Fields: map[string]any{"user": string(user)}}); err != nil {
				return err
			}
		}
		return nil
	})
	return pk, err
}

// Reasons a session grant ended (session_grants.ended_reason).
const (
	endSignOut   = "sign_out"
	endRecovered = "recovered"
	endRemoved   = "passkey_removed"
	endUpstream  = "upstream" // the provider no longer vouches: the link is gone or needs a fresh sign-in
)

// SignInOptions implements core.PasskeyService. Discoverable credentials: no allowCredentials, so an anonymous
// caller learns nothing about which credentials exist.
func (s *Service) SignInOptions(ctx context.Context, c core.ClientInfo) (core.WebAuthnOptions, error) {
	now := s.now()
	if err := s.limiter.check(c.RemoteAddr, now); err != nil {
		return core.WebAuthnOptions{}, err
	}
	if err := s.issue(c.RemoteAddr, now); err != nil {
		return core.WebAuthnOptions{}, err
	}
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return core.WebAuthnOptions{}, err
	}
	ch := webauthn.NewChallenge()
	var opts core.WebAuthnOptions
	err = s.itx(ctx, func(q *identitydb.Queries) error {
		row, err := q.CreateCeremony(ctx, identitydb.CreateCeremonyParams{
			ID: ids.New(ids.PrefixChallenge), Kind: kindSignIn, Challenge: ch, ExpiresAt: now.Add(CeremonyTTL), Now: now,
		})
		if err != nil {
			return internal("create ceremony", err)
		}
		pk, err := rp.RequestOptions(ch, nil, ceremonyTimeoutMS)
		if err != nil {
			return internal("request options", err)
		}
		opts = core.WebAuthnOptions{ChallengeID: row.ID, PublicKey: pk}
		_, err = q.SweepCeremonies(ctx, now.Add(-CeremonyTTL))
		return err
	})
	if err != nil {
		return core.WebAuthnOptions{}, internal("sign-in options", err)
	}
	return opts, nil
}

// SignIn implements core.PasskeyService: an account passkey that reaches the gateway's workspace, of an account that
// is an active member there on both sides, starts a web session with one grant for that workspace (method passkey).
func (s *Service) SignIn(ctx context.Context, resp core.WebAuthnResponse, c core.ClientInfo) (core.SignedIn, error) {
	now := s.now()
	if err := s.limiter.check(c.RemoteAddr, now); err != nil {
		return core.SignedIn{}, err
	}
	rp, err := s.relyingParty(ctx)
	if err != nil {
		return core.SignedIn{}, err
	}
	a, err := webauthn.ParseAssertion(resp.Credential)
	if err != nil {
		return core.SignedIn{}, s.failed(ctx, c, string(webauthn.ReasonMalformed), "", err)
	}
	// The DPoP proof before the challenge: a proof refused only for the server nonce (use_dpop_nonce) is retried by
	// the browser with the same assertion, so it must not spend the challenge.
	jkt, err := s.bindKey(ctx, rp, c, pathSignIn)
	if err != nil {
		return core.SignedIn{}, err
	}
	// Then spend the challenge, in its own transaction: a failed attempt can't be retried with it.
	ch, err := s.consume(ctx, resp.ChallengeID, kindSignIn, now)
	if err != nil {
		return core.SignedIn{}, s.failed(ctx, c, "challenge", "", err)
	}
	d, err := s.dir.credential(ctx, s.cfg.Workspace, a.CredentialID)
	pending := errors.Is(err, errRegistrationPending)
	if err != nil && !pending {
		return core.SignedIn{}, s.failed(ctx, c, "credential", "", err)
	}
	// Sign-in is discoverable (no allow list), so the assertion must carry the user handle, the account id
	// (WebAuthn §7.2 step 6), and it must be the credential's account.
	if !bytes.Equal(a.UserHandle, []byte(d.row.AccountID)) {
		return core.SignedIn{}, s.failed(ctx, c, "user_handle", d.row.ID, nil)
	}
	v, err := s.check(rp, ch.Challenge, a, d.row)
	if err != nil {
		return core.SignedIn{}, s.failed(ctx, c, string(webauthn.ReasonOf(err)), d.row.ID, err)
	}
	if pending {
		// The key is the passkey's (checked above), so the answer tells nothing to someone without it; not a failed
		// ceremony either: the limiter doesn't count it.
		s.cfg.Log.Warn("sign-in refused: the passkey's registration isn't in the workspace's audit log yet",
			"passkey", d.row.ID, "workspace", s.wsp())
		return core.SignedIn{}, errRegistrationPending
	}
	// An idp passkey follows the provider (upstreamPasskey): checked once the assertion is the passkey's, so nobody
	// else makes kelso ask the provider about its user.
	if err := s.upstreamPasskey(ctx, s.cfg.Workspace, d.rec); err != nil {
		return core.SignedIn{}, err
	}
	// The use is recorded, refusing a removed passkey, in the transaction that creates the session, with the
	// account locked first as a recovery or a removal locks it: one that commits first refuses this sign-in, one that
	// commits after ends its session. sign_in goes to the audit outbox in the same transaction.
	var ns newSession
	signInHook(signInChecked)
	err = s.itxAudited(ctx, func(q *identitydb.Queries, ob *outbox) error {
		if _, err := q.LockAccount(ctx, d.row.AccountID); err != nil {
			return internal("lock account", err)
		}
		if err := recordUse(ctx, q, d.row, v, now); err != nil {
			return err
		}
		signInHook(signInRecorded)
		var err error
		if ns, err = s.createSession(ctx, q, d.row.AccountID, &d.row.ID, jkt, now); err != nil {
			return err
		}
		return s.enqueue(ctx, q, ob, core.AuditEntry{Workspace: s.cfg.Workspace, Kind: core.AuditAuth, Event: EventSignIn,
			Time: now, Fields: map[string]any{"user": string(d.rec.User), "passkey": d.row.ID}})
	})
	if err != nil {
		return core.SignedIn{}, s.failed(ctx, c, string(webauthn.ReasonOf(err)), d.row.ID, err)
	}
	return s.signedIn(ctx, ns, d.rec.User, jkt != nil)
}

// Points of a sign-in where tests run a concurrent change (export_test.go): after the assertion is checked, before
// the transaction; and inside it, once the use is recorded.
const (
	signInChecked  = "checked"
	signInRecorded = "recorded"
)

// signInHook is a no-op outside tests.
var signInHook = func(string) {}

// verify checks an assertion against a stored passkey and, with record, stores the new sign counter in its own
// identity transaction (recordUse).
func (s *Service) verify(ctx context.Context, rp webauthn.RelyingParty, challenge []byte, a webauthn.Assertion,
	pk identitydb.AccountPasskey, now time.Time, record bool) error {
	v, err := s.check(rp, challenge, a, pk)
	if err != nil || !record {
		return err
	}
	return s.itx(ctx, func(q *identitydb.Queries) error { return recordUse(ctx, q, pk, v, now) })
}

// check verifies an assertion against a stored passkey.
func (s *Service) check(rp webauthn.RelyingParty, challenge []byte, a webauthn.Assertion, pk identitydb.AccountPasskey) (webauthn.Verified, error) {
	count, ok := counter(pk.SignCount)
	if !ok {
		return webauthn.Verified{}, internal("sign count", nil)
	}
	return rp.VerifyAssertion(challenge, a, webauthn.Credential{ID: pk.CredentialID, PublicKey: pk.PublicKey,
		Alg: pk.Alg, SignCount: count, BackupEligible: pk.BackupEligible, BackupState: pk.BackupState})
}

// recordUse stores the sign counter of a verified assertion in q's transaction. The update refuses a counter that
// didn't increase, so one assertion can't be used twice concurrently, and a passkey removed meanwhile; both are
// the counter reason. The passkey's row stays locked until the transaction ends.
func recordUse(ctx context.Context, q *identitydb.Queries, pk identitydb.AccountPasskey, v webauthn.Verified, now time.Time) error {
	_, err := q.RecordAccountPasskeyUse(ctx, int64(v.SignCount), v.BackupState, now, pk.ID)
	if store.IsNotFound(err) {
		return &webauthn.Error{Reason: webauthn.ReasonCounter}
	}
	if err != nil {
		return internal("record passkey use", err)
	}
	return nil
}

func counter(v int64) (uint32, bool) {
	if v < 0 || v > 1<<32-1 {
		return 0, false
	}
	return uint32(v), true
}

// consume spends a ceremony in its own committed transaction.
func (s *Service) consume(ctx context.Context, id, kind string, now time.Time) (identitydb.WebauthnCeremony, error) {
	if ids.Check(ids.PrefixChallenge, id) != nil {
		return identitydb.WebauthnCeremony{}, errRefused
	}
	var ch identitydb.WebauthnCeremony
	err := s.itx(ctx, func(q *identitydb.Queries) error {
		var err error
		ch, err = q.ConsumeCeremony(ctx, now, id, kind)
		if store.IsNotFound(err) {
			return errRefused
		}
		return err
	})
	return ch, err
}

// spendConfirm spends a passkey confirmation challenge of purpose in its own committed transaction.
func (s *Service) spendConfirm(ctx context.Context, id, purpose string, now time.Time) (store.ConfirmChallenge, error) {
	if ids.Check(ids.PrefixConfirmChallenge, id) != nil {
		return store.ConfirmChallenge{}, errRefused
	}
	var ch store.ConfirmChallenge
	err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		ch, err = q.ConfirmSpend(ctx, store.ConfirmSpendParams{Now: now, WorkspaceID: s.wsp(), ID: id, Purpose: purpose,
			Method: string(core.ConfirmPasskey)})
		if store.IsNotFound(err) {
			return errRefused
		}
		return err
	})
	return ch, err
}

// failed records a failed attempt for the client's address (rate limit) and, within the cap, an audit entry, also when
// the client has gone, and returns the one public refusal. An internal error is returned as such.
func (s *Service) failed(ctx context.Context, c core.ClientInfo, reason, passkey string, cause error) error {
	if cause != nil && kelsoCode(cause) == problem.Internal {
		return cause
	}
	if s.limiter.fail(c.RemoteAddr, s.now()) {
		fields := map[string]any{"reason": reason}
		if passkey != "" {
			fields["passkey"] = passkey
		}
		_ = audit.Refused(ctx, s.cfg.Workspace, core.AuditAuth, func(ctx context.Context) error {
			return s.tx(ctx, func(q *store.Queries) error {
				return s.audit(ctx, q, core.AuditAuth, EventAssertionFailed, fields)
			})
		})
	}
	return refusedErr()
}

// kelsoCode classifies an error: "" for nil, unauthenticated for a refused WebAuthn ceremony, the code of a
// *kelso.Error, and internal for anything else.
func kelsoCode(err error) problem.Code {
	var we *webauthn.Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &we):
		return problem.Unauthenticated
	}
	return kelso.CodeOf(err)
}

// Paths of the ceremonies that start a web session: a DPoP proof sent with them must name POST and the workspace
// origin + this path (RFC 9449 htm, htu), whatever URL the request arrived on.
const (
	pathEnrol  = "/v1/auth/enrol"
	pathSignIn = "/v1/auth/sign-in"
)

// bindKey returns the thumbprint of the DPoP key a new web session is bound to: the proof in the request that
// starts it (enrolment or sign-in), checked by the ProofVerifier against htm POST and htu origin + path, both
// computed here. A proof is required (invalid_dpop without one) unless AllowUnboundSessions; then a request
// without one starts an unbound session.
func (s *Service) bindKey(ctx context.Context, rp webauthn.RelyingParty, c core.ClientInfo, path string) (*string, error) {
	if c.DPoP == "" {
		if s.cfg.AllowUnboundSessions {
			return nil, nil
		}
		return nil, kelso.New(problem.InvalidDPoP, "a DPoP proof is required to start a web session")
	}
	if s.cfg.DPoP == nil {
		return nil, kelso.New(problem.InvalidDPoP, "")
	}
	jkt, err := s.cfg.DPoP.VerifyProof(ctx, c.DPoP, http.MethodPost, rp.Origin+path)
	if err != nil || jkt == "" {
		return nil, kelso.New(problem.InvalidDPoP, "")
	}
	return &jkt, nil
}

// newSession is a web session just created; cookie is returned to the browser once.
type newSession struct {
	id, cookie string
	idle, abs  time.Time
}

// sessionSecret is the size of the secret in a web session's cookie, in bytes.
const sessionSecret = 32

func newSessionCookie() string {
	secret := make([]byte, sessionSecret)
	_, _ = rand.Read(secret)
	return base64.RawURLEncoding.EncodeToString(secret)
}

// sessionCookie reports whether c has the form of a web session's cookie.
func sessionCookie(c string) bool {
	if len(c) != base64.RawURLEncoding.EncodedLen(sessionSecret) {
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(c)
	return err == nil
}

// createSession creates, in q's transaction, a web session of account admitted by passkey, with its one grant for
// the gateway's workspace (method passkey, 29 Web sessions and the switcher), and records the sign-in on the account.
func (s *Service) createSession(ctx context.Context, q *identitydb.Queries, account string, passkey, jkt *string, now time.Time) (newSession, error) {
	ns := newSession{id: ids.New(ids.PrefixWebSession), cookie: newSessionCookie(),
		idle: now.Add(s.cfg.IdleTimeout), abs: now.Add(s.cfg.AbsoluteTimeout)}
	if _, err := q.InsertAccountSession(ctx, identitydb.InsertAccountSessionParams{
		ID: ns.id, IDHash: sha([]byte(ns.cookie)), AccountID: account, PasskeyID: passkey, DpopJkt: jkt, Now: now,
		IdleExpiresAt: ns.idle, AbsoluteExpiresAt: ns.abs,
	}); err != nil {
		return newSession{}, internal("create web session", err)
	}
	if err := q.InsertSessionGrant(ctx, identitydb.InsertSessionGrantParams{SessionID: ns.id, WorkspaceID: s.wsp(),
		Method: grantPasskey, Now: now, ExpiresAt: ns.abs}); err != nil {
		return newSession{}, internal("create session grant", err)
	}
	if err := q.TouchAccountSignIn(ctx, now, account); err != nil {
		return newSession{}, internal("record sign-in", err)
	}
	return ns, nil
}

// grantPasskey is the method of a grant a passkey admitted (session_grants.method).
const grantPasskey = "passkey"

// signedIn is the answer to a sign-in or an enrolment: the principal of user in the gateway's workspace.
func (s *Service) signedIn(ctx context.Context, ns newSession, user core.UserID, bound bool) (core.SignedIn, error) {
	var out core.SignedIn
	err := s.tx(ctx, func(q *store.Queries) error {
		u, err := q.GetUser(ctx, s.wsp(), string(user))
		if err != nil {
			return internal("get user", err)
		}
		p, err := s.userPrincipal(ctx, q, u.ID, ns.id, ns.abs.Add(-s.cfg.AbsoluteTimeout), bound)
		if err != nil {
			return err
		}
		p.WebSessionExpiresAt, p.WebSessionIdle, p.WebSessionIdleExpiresAt = ns.abs, s.cfg.IdleTimeout, ns.idle
		out = core.SignedIn{Principal: p, Handle: u.Handle, DisplayName: u.DisplayName, Cookie: ns.cookie,
			IdleExpiresAt: ns.idle, ExpiresAt: ns.abs}
		return nil
	})
	return out, err
}

// SignOut implements core.PasskeyService: the session ends, or with everywhere every session of the account, with
// all their grants.
func (s *Service) SignOut(ctx context.Context, p core.Principal, everywhere bool) error {
	if p.WebSession == "" || p.Workspace != s.cfg.Workspace {
		return kelso.New(problem.InvalidInput, "not a web session")
	}
	now := s.now()
	return s.itxAudited(ctx, func(q *identitydb.Queries, ob *outbox) error {
		sess, err := q.GetSessionByID(ctx, s.wsp(), p.WebSession)
		if store.IsNotFound(err) {
			return kelso.New(problem.InvalidInput, "not a web session")
		}
		if err != nil {
			return internal("get web session", err)
		}
		var n int64
		if everywhere {
			n, err = q.RevokeAccountSessions(ctx, now, sess.AccountID, endSignOut)
		} else {
			n, err = q.RevokeAccountSession(ctx, now, sess.ID, endSignOut)
		}
		if err != nil {
			return internal("revoke session", err)
		}
		return s.enqueue(ctx, q, ob, core.AuditEntry{Workspace: s.cfg.Workspace, Kind: core.AuditAuth, Event: EventSignOut,
			Time: now, Fields: map[string]any{"user": string(p.Root()), "session": p.WebSession, "everywhere": everywhere,
				"sessions_ended": n}})
	})
}

func passkeyName(n string) (string, bool) {
	n = strings.TrimSpace(n)
	if n == "" {
		return "passkey", true
	}
	return n, text(n, 1, maxNameLen)
}

// text reports whether s is valid UTF-8 of lo..hi characters without control or format characters (bidi
// overrides and isolates, zero-width characters), which could make a name shown to the user read as something else.
func text(s string, lo, hi int) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n := utf8.RuneCountInString(s)
	if n < lo || n > hi {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
