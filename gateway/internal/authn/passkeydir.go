package authn

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/webauthn"
)

// Directory implements core.PasskeyDirectory over the identity side's account_passkeys (29 Passkey
// provenance): the only way step-up, approval decisions and the owner passkeys read passkeys. A
// passkey is returned for workspace wsp only when it is active, its provenance reaches wsp ('account', or an 'idp'
// passkey of wsp), its account is active, and the account is an active member of wsp on both sides
// (store.CheckMembership); not_found otherwise. Its relying party is the instance's (identity.instance).
type Directory struct {
	st   *store.Store
	idn  *store.Identity
	name string
	log  *slog.Logger

	mu sync.Mutex
	rp *webauthn.RelyingParty

	// admit, when set, is the further check of a passkey Credential returns (the authn service's: an idp passkey
	// follows the provider, upstreamPasskey).
	admit func(ctx context.Context, wsp core.WorkspaceID, rec core.PasskeyRecord) error
}

var _ core.PasskeyDirectory = (*Directory)(nil)

// NewDirectory returns the directory over st (kelso_app) and idn (the install's identity role). rpName is shown by
// some authenticators; log receives membership_inconsistent (nil: slog.Default()).
func NewDirectory(st *store.Store, idn *store.Identity, rpName string, log *slog.Logger) (*Directory, error) {
	if st == nil || idn == nil {
		return nil, errors.New("authn: the directory needs the workspace and the identity store")
	}
	if rpName == "" {
		rpName = "kelso"
	}
	if log == nil {
		log = slog.Default()
	}
	return &Directory{st: st, idn: idn, name: rpName, log: log}, nil
}

// RelyingParty returns the instance's relying party (identity.instance: rp_id and origin), read once.
func (d *Directory) RelyingParty(ctx context.Context) (webauthn.RelyingParty, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.rp != nil {
		return *d.rp, nil
	}
	var in identitydb.Instance
	err := d.idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		var err error
		in, err = q.GetInstance(ctx)
		return err
	})
	if err != nil {
		return webauthn.RelyingParty{}, internal("load instance", err)
	}
	rp := webauthn.RelyingParty{ID: in.RpID, Origin: in.Origin, Name: d.name}
	if err := rp.Validate(); err != nil {
		return webauthn.RelyingParty{}, internal("instance relying party", err)
	}
	d.rp = &rp
	return rp, nil
}

// member is the two-sided membership check (store.CheckMembership) with the disagreement logged
// (membership_inconsistent, 29 Two-sided membership): account's user in wsp, store.ErrNotMember,
// store.ErrMembershipInconsistent, or an internal error.
func (d *Directory) member(ctx context.Context, account string, wsp core.WorkspaceID) (core.UserID, error) {
	u, err := store.CheckMembership(ctx, d.st, d.idn, account, wsp)
	switch {
	case err == nil:
		return u, nil
	case errors.Is(err, store.ErrMembershipInconsistent):
		d.log.WarnContext(ctx, "membership_inconsistent: the membership index and the workspace disagree; access denied",
			"account", account, "workspace", string(wsp))
		return "", err
	case errors.Is(err, store.ErrNotMember):
		return "", err
	}
	return "", internal("check membership", err)
}

// refusedMembership reports a refusal of the two-sided membership check (not a member, or the sides disagree), as
// opposed to an internal error.
func refusedMembership(err error) bool {
	return errors.Is(err, store.ErrNotMember) || errors.Is(err, store.ErrMembershipInconsistent)
}

// reaches reports whether a passkey's provenance admits it to wsp (29 Passkey provenance).
func reaches(pk identitydb.AccountPasskey, wsp core.WorkspaceID) bool {
	switch core.PasskeyProvenance(pk.Provenance) {
	case core.ProvenanceAccount:
		return true
	case core.ProvenanceIdP:
		return pk.IdpWorkspace != nil && *pk.IdpWorkspace == string(wsp)
	}
	return false
}

// dirPasskey is a directory record with the stored row authn needs to verify an assertion.
type dirPasskey struct {
	rec core.PasskeyRecord
	row identitydb.AccountPasskey
}

func (d *Directory) record(rp webauthn.RelyingParty, pk identitydb.AccountPasskey, user core.UserID) dirPasskey {
	count, _ := counter(pk.SignCount)
	r := core.PasskeyRecord{
		PasskeyKey: core.PasskeyKey{ID: core.PasskeyID(pk.ID), User: user, COSEKey: pk.PublicKey, Alg: int(pk.Alg),
			RPID: rp.ID, Origin: rp.Origin, SignCount: count},
		Account: core.AccountID(pk.AccountID), Provenance: core.PasskeyProvenance(pk.Provenance), CredentialID: pk.CredentialID,
	}
	if pk.IdpWorkspace != nil {
		r.IdPWorkspace = core.WorkspaceID(*pk.IdpWorkspace)
	}
	return dirPasskey{rec: r, row: pk}
}

func notFoundPasskey() error { return kelso.New(problem.NotFound, "passkey") }

// credential finds the passkey of a credential id for wsp, with its stored row.
func (d *Directory) credential(ctx context.Context, wsp core.WorkspaceID, cred []byte) (dirPasskey, error) {
	if len(cred) == 0 || len(cred) > webauthn.MaxCredentialIDBytes || ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return dirPasskey{}, notFoundPasskey()
	}
	rp, err := d.RelyingParty(ctx)
	if err != nil {
		return dirPasskey{}, err
	}
	var pk identitydb.AccountPasskey
	var pending bool
	err = d.idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		var err error
		if pk, err = q.GetAccountPasskeyByCredential(ctx, cred); err != nil {
			return err
		}
		// Not before its passkey.registered is in wsp's log (the audit outbox): what it signed would come first.
		if pending, err = q.PasskeyRegistrationPending(ctx, pk.ID, string(wsp)); err != nil {
			return err
		}
		a, err := q.GetAccount(ctx, pk.AccountID)
		if err == nil && a.Status != "active" {
			return notFoundPasskey()
		}
		return err
	})
	switch {
	case store.IsNotFound(err), kelso.CodeOf(err) == problem.NotFound:
		return dirPasskey{}, notFoundPasskey()
	case err != nil:
		return dirPasskey{}, internal("get passkey", err)
	case pk.RemovedAt != nil || !reaches(pk, wsp):
		return dirPasskey{}, notFoundPasskey()
	}
	user, err := d.member(ctx, pk.AccountID, wsp)
	if refusedMembership(err) {
		return dirPasskey{}, notFoundPasskey()
	}
	if err != nil {
		return dirPasskey{}, err
	}
	if pending {
		return d.record(rp, pk, user), errRegistrationPending
	}
	return d.record(rp, pk, user), nil
}

// errRegistrationPending refuses a passkey of the workspace's member whose passkey.registered for the workspace
// waits in the audit outbox (credential returns the passkey with it). Sign-in and step-up answer it as it is, once
// the assertion is shown to come from the key, and don't count it as a failed ceremony; the delivery is retried
// every OutboxRetry, and a stuck one fails readiness (audit_outbox).
var errRegistrationPending = kelso.New(problem.Transient,
	"this passkey was registered moments ago and can't be used here until the workspace's audit log records it; try again in a minute")

// pendingFor reports whether user's account has active passkeys kept from wsp by a pending registration.
func (d *Directory) pendingFor(ctx context.Context, wsp core.WorkspaceID, user core.UserID) (bool, error) {
	account, err := d.accountOf(ctx, wsp, user)
	if err != nil {
		return false, err
	}
	var n int64
	if err := d.idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		var err error
		n, err = q.CountPendingPasskeys(ctx, string(wsp), account)
		return err
	}); err != nil {
		return false, internal("count pending passkeys", err)
	}
	return n > 0, nil
}

// accountOf returns the account of user in wsp, when both membership sides agree on it; not_found otherwise.
func (d *Directory) accountOf(ctx context.Context, wsp core.WorkspaceID, user core.UserID) (string, error) {
	if ids.Check(ids.PrefixUser, string(user)) != nil {
		return "", kelso.New(problem.NotFound, "user")
	}
	var account string
	err := d.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		u, err := q.GetUser(ctx, string(wsp), string(user))
		if err != nil {
			return err
		}
		if u.AccountID == nil || u.Status != core.UserActive {
			return kelso.New(problem.NotFound, "user")
		}
		account = *u.AccountID
		return nil
	})
	switch {
	case store.IsNotFound(err), kelso.CodeOf(err) == problem.NotFound:
		return "", kelso.New(problem.NotFound, "user")
	case err != nil:
		return "", internal("get user", err)
	}
	got, err := d.member(ctx, account, wsp)
	if refusedMembership(err) {
		return "", kelso.New(problem.NotFound, "user")
	}
	if err != nil {
		return "", err
	}
	if got != user {
		return "", kelso.New(problem.NotFound, "user")
	}
	return account, nil
}

// forUser returns the active passkeys of user's account that reach wsp, with their stored rows; not_found when
// user is no active member of wsp with an active account.
func (d *Directory) forUser(ctx context.Context, wsp core.WorkspaceID, user core.UserID) ([]dirPasskey, error) {
	account, err := d.accountOf(ctx, wsp, user)
	if err != nil {
		return nil, err
	}
	rp, err := d.RelyingParty(ctx)
	if err != nil {
		return nil, err
	}
	var rows []identitydb.AccountPasskey
	err = d.idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		a, err := q.GetAccount(ctx, account)
		if err != nil {
			return err
		}
		if a.Status != "active" {
			return kelso.New(problem.NotFound, "user")
		}
		rows, err = q.ListReachingPasskeys(ctx, account, string(wsp))
		return err
	})
	switch {
	case store.IsNotFound(err), kelso.CodeOf(err) == problem.NotFound:
		return nil, kelso.New(problem.NotFound, "user")
	case err != nil:
		return nil, internal("list passkeys", err)
	}
	out := make([]dirPasskey, len(rows))
	for i, pk := range rows {
		out[i] = d.record(rp, pk, user)
	}
	return out, nil
}

// Credential implements core.PasskeyDirectory.
func (d *Directory) Credential(ctx context.Context, wsp core.WorkspaceID, credentialID []byte) (core.PasskeyRecord, error) {
	r, err := d.credential(ctx, wsp, credentialID)
	if errors.Is(err, errRegistrationPending) {
		return core.PasskeyRecord{}, notFoundPasskey()
	}
	if err == nil && d.admit != nil {
		err = d.admit(ctx, wsp, r.rec)
	}
	if err != nil {
		return core.PasskeyRecord{}, err
	}
	return r.rec, nil
}

// ForUser implements core.PasskeyDirectory.
func (d *Directory) ForUser(ctx context.Context, wsp core.WorkspaceID, user core.UserID) ([]core.PasskeyRecord, error) {
	rs, err := d.forUser(ctx, wsp, user)
	if err != nil {
		return nil, err
	}
	out := make([]core.PasskeyRecord, len(rs))
	for i, r := range rs {
		out[i] = r.rec
	}
	return out, nil
}
