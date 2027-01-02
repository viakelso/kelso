package state

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/manifest"
)

// Credential action ops (CredentialAction.op, grant credential-action op).
const (
	OpPut           = "put"
	OpRotate        = "rotate"
	OpDelete        = "delete"
	OpDisable       = "disable"
	OpCheck         = "check"
	OpOAuthBegin    = "oauth.begin"
	OpOAuthComplete = "oauth.complete"
	OpDestroy       = "destroy"  // only in a broker pool's store
	opWithdraw      = "withdraw" // only in the change log
)

// Commit is a credential to store after the identity probe (06 Account pin and the account index).
type Commit struct {
	Connection string
	Slot       string
	Kind       string // store.KindToken, store.KindOAuth2 or store.KindApp (slot "app")
	Secret     []byte
	ExpiresAt  time.Time
	Scopes     []string
	ClientID   string // slot "app": the OAuth client id
	Variant    string // a sign-in: the manifest's OAuth variant to record for it
	Source     string // SourceTunnel or SourceLocal
	ChangeID   string // tunnel: the change id (put/rotate) or "" (OAuth)
	// Expect, when set, is the version the caller read (an OAuth refresh: the credential it refreshed). The commit
	// fails with a store.ErrVersionConflict ChangeError if the slot holds another version by then. When nil, the
	// version is read before the probe, so a concurrent commit during the probe still conflicts.
	Expect *uint32
	// Destination, when set, is the connection's (State.Destination) when the credential was
	// asked for: a sign-in that began, a prompt that was shown, a token that was sealed. The commit is refused
	// (request_mismatch) once the connection has another one, so the credential is neither tried nor stored for a host
	// it isn't for.
	Destination []string
	// AccountChecked says the credential is an MCP sign-in whose account the broker checked against the
	// connection's (mcp.identity; oauth completeMCP). A credential for the MCP server's slot of a manifest that sets
	// mcp.identity is refused without it: a pasted token can't be checked.
	AccountChecked bool
	// Generation is the sign-in's number in a broker pool's store (store.NewGeneration), given before anything was
	// exchanged. A local credential without one gets its number before the probe.
	Generation uint64
	// App is the OAuth app that made the credential, nil when that isn't known. A pasted one never has any.
	App *store.App
	// Consumer is for whom the sign-in was (SignInConsumer). Unless it is zero, another consumer's consent refuses the commit.
	Consumer store.Consumer
	// Consent is what the person agreed to at this sign-in, nil when its consumer isn't known: consumer, scopes and
	// generation. The commit adds app, account and time.
	Consent *store.Consent
	// PastedBy is whose request entered the token, as the gateway signed it (grant.Action.Consumer).
	PastedBy string
	pastedAs store.Consumer // whose consent the token is (pasteConsent), with its number
	pasted   uint64         // 0 for none
	entry    *store.EntryID // the sealed entry it came as over the tunnel
	number   uint64         // store.Entry.Number
}

// SameDestination reports whether a and b send a credential to the same places. The file hosts need no look: they follow
// from the connector, its major and the config.
func SameDestination(a, b brokerlocal.ConnectionRecord) bool {
	return slices.Equal(a.Destination(nil), b.Destination(nil))
}

var errDestination = errors.New("the connection has another destination")

func destinationChanged() *ChangeError {
	return &ChangeError{Code: grant.RefusalRequestMismatch, Err: errDestination,
		Reason: "the connection's host or fence changed meanwhile: check where it goes now and start again"}
}

// Committed is what may be reported about a committed credential: metadata only.
type Committed struct {
	Account    Account
	Version    uint32
	Revision   int64 // store.CredentialMeta.Revision
	Scopes     []string
	Expires    time.Time
	ClientID   string
	Generation uint64 // Commit.Generation
	// AccountWas is the earlier account id when this action moved the pin to the manifest's account.stable_id.
	AccountWas string
	// ActsAsWas is the earlier Account.ActsAs when this action gave the record another one.
	ActsAsWas string
	// Record is the stored dCBOR record when the commit changed it (the first credential pins the account), so the
	// outcome carries it and the gateway's copy stays current; nil otherwise.
	Record []byte
	// RecordRevision is the write that changed it (store.Tx.RecordRevision); 0 when Record is nil.
	RecordRevision int64
	// NoConsent says that the token entered is nobody's consent (pasteConsent), StillWithdrawn that a withdrawal goes on
	// because of that.
	NoConsent, StillWithdrawn bool
}

// CommitCredential stores a credential after its identity probe: the probe runs with the new secret before
// anything is stored, and the account it reports must equal the connection's pin (account_mismatch) and must not
// be pinned by another connection unless the local operator allowed sharing for this one (account_pinned_elsewhere).
// The first credential sets the pin. A probe failure refuses the change (account_probe_failed) and leaves the old
// credential. The "app" slot holds the OAuth app's client id and secret and has no probe. A socket-mode stream's
// own slot (an app-level token, SocketSlot) is probed with the stream's connect call and pins no account.
//
// It is used for credential.put and rotate (ExecCredential), the broker's OAuth exchange and refresh, and the local
// operator's `credential set`. The change and its outcome go to the change log and the StateReport queue.
//
// The probe is a network call and runs without the state lock, so NARROW (the emergency brake), StateReports and
// operator commands never wait for it. Everything it relied on is checked again inside the write transaction: the
// connection and slot, the pin and the account index, and the credential version.
func (s *State) CommitCredential(ctx context.Context, c Commit) (Committed, error) {
	res, err := s.commit(ctx, c)
	s.reportCredential(c, res, err)
	return res, err
}

func (s *State) commit(ctx context.Context, c Commit) (Committed, error) {
	if c.Source != SourceTunnel && c.Source != SourceLocal {
		return Committed{}, refuse(brokerlocal.CodeInvalidObject, "source")
	}
	var rec brokerlocal.ConnectionRecord
	var ok bool
	var version uint32
	var local bool
	err := s.st.View(func(tx *store.Tx) error {
		var err error
		if rec, ok, err = tx.Record(c.Connection); err != nil || !ok {
			return err
		}
		m, has, err := tx.CredentialMeta(c.Connection, c.Slot)
		if has {
			version, local = m.Version, m.Local
		}
		return err
	})
	if err != nil {
		return Committed{}, refuse(grant.RefusalStoreUnavailable, "")
	}
	if !ok {
		return Committed{}, refuse(grant.RefusalConnectionUnknown, "")
	}
	if c.Destination != nil && !slices.Equal(c.Destination, s.Destination(rec)) {
		return Committed{}, destinationChanged()
	}
	if !slices.Contains(rec.Slots, c.Slot) {
		return Committed{}, refuse(brokerlocal.CodeInvalidObject, "slot")
	}
	if s.st.Managed() && c.Generation == 0 {
		if c.Source != SourceLocal {
			// Its sender doesn't know a number, so a late one couldn't be told from a new one after a destruction.
			return Committed{}, refuse(brokerlocal.CodeInvalidObject, "a credential without a generation")
		}
		if c.Generation, err = s.st.NewGeneration(); err != nil {
			return Committed{}, refuse(grant.RefusalStoreUnavailable, "")
		}
	}
	if c.Kind == store.KindToken {
		if err := s.pasteConsent(&c); err != nil {
			return Committed{}, err
		}
	}
	if c.Expect == nil {
		c.Expect = &version
	} else if *c.Expect != version {
		return Committed{}, versionConflict()
	}
	if brokerlocal.IsAppSlot(c.Slot) || c.Kind == store.KindApp {
		// The OAuth app's client id and secret: set on the broker host, or sealed to this broker over the tunnel
		// (06 OAuth apps). It has no identity probe; the account is probed when a user signs in with the app.
		if !brokerlocal.IsAppSlot(c.Slot) || c.Kind != store.KindApp || c.ClientID == "" {
			return Committed{}, refuse(brokerlocal.CodeInvalidObject, "app credential")
		}
		if s.st.ManagingApp() != "" {
			return Committed{}, refuse(brokerlocal.CodeAppSecretLocalOnly, "a workspace that an app manages signs in with the OAuth apps "+
				"of the pool's host (kelso-broker pool oauth-app)")
		}
		// An app the local operator set on the host stays theirs: over the tunnel a gateway could otherwise swap in
		// its own client and receive the next sign-in's code (06 OAuth apps). The host replaces or deletes it.
		if local && c.Source != SourceLocal {
			return Committed{}, refuse(brokerlocal.CodeAppSecretLocalOnly, "the OAuth app was set on the broker host")
		}
		return s.store(ctx, rec, c, Account{})
	}
	m, ok := s.ms.Get(rec.Connector, rec.Major)
	if !ok {
		return Committed{}, refuse(brokerlocal.CodeManifestUnknown, "")
	}
	if srv := m.Manifest.MCPSignInServer(); srv != nil && len(srv.Identity) > 0 && m.Manifest.MCPSignInSlot() == c.Slot && !c.AccountChecked {
		// slack 1.23.0: the MCP server's sign-in must be the connection's own account (mcp.identity), which only the
		// sign-in's token answer says.
		return Committed{}, refuse(brokerlocal.CodeAccountProbeFailed, "the MCP server's sign-in must be the "+
			"connection's own account, which a pasted token can't show: sign in instead (kelso connections oauth "+
			"<connection> --slot "+c.Slot+")")
	}
	if ownMCPSlot(m.Manifest, c.Slot) {
		return s.store(ctx, rec, c, Account{})
	}
	if m.Manifest.Account == nil {
		if c.Source != SourceLocal {
			return Committed{}, refuse(brokerlocal.CodeAccountProbeFailed, "connector declares no identity probe")
		}
		return s.store(ctx, rec, c, Account{})
	}
	req := ProbeRequest{Record: rec, Manifest: m.Manifest, Slot: c.Slot, Credential: store.Credential{
		Connection: rec.ID, Slot: c.Slot, Kind: c.Kind, Secret: store.NewSecret(c.Secret), Scopes: slices.Clone(c.Scopes),
		Servers: rec.Servers(c.Slot, s.files(rec))}}
	if st, ok := SocketSlot(m.Manifest, c.Slot); ok {
		// An app-level token: checked with the stream's connect call; it names no account and sets no pin.
		req.Stream = &st
		if _, err := s.prober.Probe(ctx, req); err != nil {
			return Committed{}, probeRefusal(err)
		}
		return s.store(ctx, rec, c, Account{})
	}
	acct, err := s.prober.Probe(ctx, req)
	if err != nil {
		return Committed{}, probeRefusal(err)
	}
	if !grant.AccountIDOK(acct.ID) {
		return Committed{}, refuse(brokerlocal.CodeAccountProbeFailed, "")
	}
	return s.store(ctx, rec, c, acct)
}

// ownMCPSlot reports whether slot is the MCP server's own (its sign-in, or a token only it takes, such as a workspace MCP
// token). The service's API doesn't take that credential, and it wasn't entered for the API's servers, so no identity
// probe runs with it and it binds no pin (manifest.PinChecked).
func ownMCPSlot(m manifest.Manifest, slot string) bool {
	return slot != "" && m.MCPTokenSlot() == slot
}

func versionConflict() *ChangeError {
	return &ChangeError{Code: grant.RefusalStoreUnavailable, Reason: "credential changed concurrently", Err: store.ErrVersionConflict}
}

// store seals and commits the credential at version *c.Expect + 1, pinning the account if it is the first. The
// connection, slot, pin and index checks run again inside the write transaction, so two connections can't pin one
// account concurrently and a change made during the probe is not overwritten.
func (s *State) store(ctx context.Context, rec brokerlocal.ConnectionRecord, c Commit, acct Account) (Committed, error) {
	for {
		res, err := s.storeOnce(ctx, rec, c, acct)
		if !errors.Is(err, errStillKept) {
			return res, err
		}
		// The account's old credential goes first, or two would exist for one account.
		if err := s.st.DestroyRetired(ctx); err != nil {
			return Committed{}, refuse(grant.RefusalStoreUnavailable, "the account's old credential isn't destroyed yet")
		}
	}
}

// errStillKept is storeOnce's answer while a key of the account's old credential may still exist.
var errStillKept = errors.New("state: the account's old credential isn't destroyed yet")

func recordChanged(a, b brokerlocal.ConnectionRecord) bool {
	return !bytes.Equal(recordDigest(a), recordDigest(b))
}

func (s *State) storeOnce(ctx context.Context, rec brokerlocal.ConnectionRecord, c Commit, acct Account) (Committed, error) {
	expect := *c.Expect
	var record []byte
	var written int64 // the revision of that write
	was, actsAsWas := "", ""
	// Whose credential it is. In a pool, one in a slot that names no account counts as the connection's account's, whose
	// limits, lock and other connections it would pass by otherwise.
	id := acct.ID
	if id == "" && s.st.Managed() && !brokerlocal.IsAppSlot(c.Slot) {
		id = rec.Account
	}
	pool := s.st.Managed() && id != ""
	if pool {
		instance, err := s.accountInstance(rec)
		if err != nil {
			return Committed{}, err
		}
		if _, err := s.accountNames(ctx, rec.Connector, instance, id); err != nil { // here, because it may ask the key backend
			return Committed{}, err
		}
	}
	var consents []store.Consent
	var goesOn bool // a withdrawal, although a token was entered
	var replaced heldConsents
	if c.Consent != nil && c.App != nil {
		one := *c.Consent
		one.App, one.Account, one.At = *c.App, acct.ID, s.now().UnixMilli()
		if one.Account == "" && c.AccountChecked {
			one.Account = rec.Account
		}
		consents = []store.Consent{one}
	}
	if c.Consumer != (store.Consumer{}) {
		var err error
		if replaced, err = s.heldConsents(ctx, rec.ID, c.Slot); err != nil {
			return Committed{}, err
		}
	}
	revision, err := s.st.SealAndPut(ctx, store.Credential{Connection: rec.ID, Slot: c.Slot, Kind: c.Kind, Secret: store.NewSecret(c.Secret),
		ExpiresAt: c.ExpiresAt, Scopes: c.Scopes, ClientID: c.ClientID, Variant: c.Variant, Local: c.Source == SourceLocal,
		Servers: rec.Servers(c.Slot, s.files(rec)), Generation: c.Generation, App: c.App, Consents: consents}, expect, func(tx *store.Tx, put func() error) error {
		record, was, actsAsWas = nil, "", "" // it may run again
		cur, ok, err := tx.Record(rec.ID)
		if err == nil && ok && s.st.Managed() && acct.ID == "" && !brokerlocal.IsAppSlot(c.Slot) && c.Source != SourceLocal && cur.Account == "" {
			// Nothing says whose credential it is, so no limit of its account would hold.
			return refuse(brokerlocal.CodeAccountProbeFailed, "this slot names no account: sign in to the connection's account first")
		}
		if err != nil {
			return err
		}
		if !ok {
			return refuse(grant.RefusalConnectionUnknown, "")
		}
		if !SameDestination(rec, cur) { // rec is what the probe used
			return destinationChanged()
		}
		if !slices.Contains(cur.Slots, c.Slot) {
			return refuse(brokerlocal.CodeInvalidObject, "slot")
		}
		if s.st.Managed() && acct.ID == "" && cur.Account != rec.Account { // the account was named meanwhile
			return versionConflict()
		}
		if c.Consumer != (store.Consumer{}) {
			if err := s.admit(tx, replaced, rec.ID, c.Slot, c.Consumer); err != nil {
				return err
			}
		}
		next := cur
		if id != "" {
			// Asked first: what follows forgets that the host named the account.
			cut := pool && c.Source != SourceLocal && !s.keepsCeiling(tx, cur)
			switch cur.Account {
			case "", id:
			case acct.Earlier:
				if err := s.mayMove(tx, cur, acct, false); err != nil {
					return err
				}
				if next, err = s.moveToStableID(tx, cur, acct); err != nil {
					return err
				}
				was = cur.Account
			default:
				return refuse(brokerlocal.CodeAccountMismatch, "")
			}
			instance := ""
			if cur.Account == "" || (pool && !inUse(tx, cur.ID)) {
				// A new pin: the account must not be pinned by another connection, enabled or disabled, unless
				// the local operator allowed sharing for this one. A disabled holder still blocks: the gateway can
				// disable a connection alone, and freeing its account would let it move the account to a sibling
				// with a wider ceiling. Only the host frees it (`kelso-broker connection delete`, or
				// --allow-shared-account on the new connection). A connection that already holds its pin keeps
				// it, even after another connection was allowed to share the account. The refusal's reason names
				// the holder for the local operator.
				//
				// In a pool a holder whose credential is gone frees the account, because the account keeps its limit
				// (limits.go). Its pin stays, so it is asked again before it signs in once more.
				shared := cur.AllowSharedAccount != nil && *cur.AllowSharedAccount
				if instance, err = s.accountInstance(cur); err != nil {
					return err
				}
				if pool && cur.Account != "" && tx.DestructionPending() {
					return errStillKept // its own, for all that is known
				}
				ids := tx.AccountIDs(cur.Connector, instance, id)
				if acct.Earlier != "" { // a holder that hasn't moved to the stable id yet
					ids = append(ids, acct.Earlier)
				}
				var holders []string
				for _, one := range ids {
					holders = append(holders, tx.AccountHoldersAt(cur.Connector, instance, one)...)
				}
				for _, h := range holders {
					if h == cur.ID || shared {
						continue
					}
					if !pool || inUse(tx, h) {
						return refuse(brokerlocal.CodeAccountPinnedElsewhere, h)
					}
					if tx.DestructionPending() {
						return errStillKept
					}
				}
			}
			if cur.Account == "" {
				next.Account = id
				if err := tx.IndexAccountAt(cur.Connector, instance, id, cur.ID); err != nil {
					return err
				}
			}
			if acct.ID != "" {
				if err := s.knowAccount(tx, next, acct.Earlier, !acct.ActsAsFixed); err != nil {
					return err
				}
			}
			if pool {
				account, err := s.accountKeys(tx, next)
				if err != nil {
					return err
				}
				if cut {
					if next, err = s.cutToCap(tx, next); err != nil {
						return err
					}
				}
				if next, err = s.activate(tx, next, c.Source, account); err != nil {
					return err
				}
			}
			if acct.ActsAsFixed && next.AccountActsAs != acct.ActsAs {
				actsAsWas, next.AccountActsAs = next.AccountActsAs, acct.ActsAs
			}
			if recordChanged(cur, next) {
				if err := tx.PutRecord(next); err != nil {
					return err
				}
				written = tx.RecordRevision()
				if record, err = brokerlocal.Marshal(next); err != nil {
					return err
				}
			}
		}
		stored := put
		if c.entry != nil {
			stored = func() error { return tx.StoreEntry(rec.ID, c.Slot, *c.entry, put) }
		}
		if err := stored(); err != nil {
			if errors.Is(err, store.ErrEntryUsed) {
				return refuse(brokerlocal.CodeEntryUsed, "")
			}
			if errors.Is(err, store.ErrVersionConflict) {
				return versionConflict()
			}
			if errors.Is(err, store.ErrRetired) {
				return retiredSignIn()
			}
			return err
		}
		if c.Kind == store.KindToken {
			if goesOn, err = s.notePaste(tx, c); err != nil {
				return err
			}
		}
		outcome := brokerlocal.OutcomeApplied
		if c.Source == SourceLocal {
			outcome = brokerlocal.OutcomeAppliedLocally
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: c.Source, ChangeID: c.ChangeID,
			Kind: brokerlocal.KindCredential, ID: cur.ID, PrevDigest: recordDigest(cur), NewDigest: recordDigest(next),
			Outcome: outcome})
	})
	if err != nil {
		if Code(err) != "" || errors.Is(err, errStillKept) {
			return Committed{}, err
		}
		if errors.Is(err, store.ErrInvalid) {
			return Committed{}, refuse(brokerlocal.CodeInvalidObject, "credential")
		}
		return Committed{}, refuse(grant.RefusalStoreUnavailable, "")
	}
	s.maintain()
	s.destroyRetired(ctx) // the credential this one replaced
	return Committed{Account: acct, Version: expect + 1, Revision: revision, Scopes: slices.Clone(c.Scopes), Expires: c.ExpiresAt,
		ClientID: c.ClientID, Record: record, RecordRevision: written, Generation: c.Generation, AccountWas: was, ActsAsWas: actsAsWas,
		NoConsent: c.Kind == store.KindToken && c.pasted == 0, StillWithdrawn: goesOn}, nil
}

// mayMove refuses to move a pin that only has the same text as the answer's earlier id: it is a stable id already, or
// known as the earlier one of another account. So a pin moves once.
//
// own says that the answer is to the credential the connection has. An id that can be given to somebody else
// (ActsAsFixed) needs that: a new credential that shows it can be its next owner's. Otherwise only the operator's order
// binds the two, whoever had the id before.
func (s *State) mayMove(tx *store.Tx, cur brokerlocal.ConnectionRecord, acct Account, own bool) error {
	if acct.ActsAsFixed && !own {
		if tx.PinIsGiven(cur.ID) {
			return nil
		}
		return refuse(brokerlocal.CodeAccountMismatch, "the account's address can be somebody else's by now: check the "+
			"connection while its present credential works, or name the account on the broker host "+
			"(kelso-broker connection set "+cur.ID+" --account)")
	}
	instance, err := s.accountInstance(cur)
	if err != nil {
		return err
	}
	known := tx.StableAccount(cur.Connector, instance, acct.Earlier)
	if tx.PinIsStable(cur.ID) || known != acct.Earlier && known != acct.ID {
		return refuse(brokerlocal.CodeAccountMismatch, "")
	}
	return nil
}

// moveToStableID moves a pin made with the manifest's account.id to the account.stable_id of the same answer
// (acct.Earlier is the pin) in the account index, and returns the record with it. The caller tells of the pair
// (knowAccount) and stores the record.
func (s *State) moveToStableID(tx *store.Tx, cur brokerlocal.ConnectionRecord, acct Account) (brokerlocal.ConnectionRecord, error) {
	next := cur
	next.Account = acct.ID
	if acct.ActsAsFixed {
		next.AccountActsAs = acct.ActsAs
	}
	free := next
	if s.st.Managed() && (next.AllowSharedAccount == nil || !*next.AllowSharedAccount) {
		// As at a sign-in to a pool: a holder whose credential is gone frees the account.
		instance, err := s.accountInstance(next)
		if err != nil {
			return cur, err
		}
		for _, h := range tx.AccountHoldersAt(next.Connector, instance, next.Account) {
			if h != next.ID && (inUse(tx, h) || tx.DestructionPending()) {
				return cur, refuse(brokerlocal.CodeAccountPinnedElsewhere, h)
			}
		}
		yes := true
		free.AllowSharedAccount = &yes // reindexAccount's own look at the holders is done
	}
	_, err := s.reindexAccount(tx, cur, free)
	return next, err
}

// reportCredential queues the outcome of a credential change and logs a refusal. Callers don't hold s.mu.
func (s *State) reportCredential(c Commit, res Committed, err error) {
	out := &brokerv1.ChangeOutcome{ChangeId: c.ChangeID, Kind: KindCredential, Id: c.Connection,
		AppClientId: res.ClientID, Object: res.Record, RecordRevision: res.RecordRevision, AccountLabel: res.Account.Label,
		AccountKind: res.Account.Kind, AccountContext: res.Account.Context, AccountAdmin: res.Account.Admin,
		AccountActsAs: res.Account.ActsAs, CredentialRevision: res.Revision}
	switch {
	case err != nil:
		out.Status, out.Code = brokerlocal.OutcomeRefused, changeCode(err)
		s.logRefused(brokerlocal.ChangeLogEntry{Source: c.Source, ChangeID: truncate(c.ChangeID),
			Kind: brokerlocal.KindCredential, ID: truncate(c.Connection), Outcome: brokerlocal.OutcomeRefused, Code: out.Code},
			func(tx *store.Tx) []byte { return s.objectDigest(tx, KindNarrow, c.Connection) })
	case c.Source == SourceLocal:
		out.Status = brokerlocal.OutcomeAppliedLocally
	default:
		out.Status = brokerlocal.OutcomeApplied
	}
	s.mu.Lock()
	s.queue(out)
	s.mu.Unlock()
}

// ExecCredential runs a credential action whose grant passed the verification order (steps 1–9): put and rotate
// commit the held CREDENTIAL proposal named by the action, check probes the stored credential against the pin. The
// OAuth ops belong to the broker's OAuth package; delete and disable are refused over the tunnel (local_only:
// destroying a secret is local, and disabling a connection is a NARROW proposal).
//
// The result is metadata only. Errors are *grant.Error with the refusal code for ExecResult.refusal.
func (s *State) ExecCredential(ctx context.Context, g grant.Grant, a *brokerv1.CredentialAction) (*brokerv1.CredentialResult, error) {
	slot := slotOf(g.Act.Slot)
	switch a.GetOp() {
	case OpDestroy:
		newer, err := s.destroy(ctx, g.Con, slot, a.GetGeneration())
		if err != nil {
			return nil, credentialRefusal(err)
		}
		return &brokerv1.CredentialResult{Generation: a.GetGeneration(), Newer: newer}, nil
	case OpPut, OpRotate:
		// put and rotate are the same operation (set the slot from the held change, whether or not it holds a
		// credential); the gateway names whichever its flow calls it. A connection locked since the change was held
		// refuses it (27).
		if err := s.RemoteCredentialAllowed(g.Con, slot); err != nil {
			return nil, &grant.Error{Code: grant.RefusalLocalOnly, Reason: ReasonOf(err)}
		}
		s.mu.Lock()
		pc, ok := s.takePending(a.GetChangeId(), g.Con, slot)
		s.mu.Unlock()
		if !ok {
			return nil, &grant.Error{Code: grant.RefusalChangeRequired, Reason: "no held change for this grant"}
		}
		if pc.sealed == nil { // holdCredential reported it
			return nil, credentialRefusal(refuse(pc.refused, ""))
		}
		c := Commit{Connection: g.Con, Slot: slot, Kind: store.KindToken, Source: SourceTunnel, ChangeID: a.GetChangeId(),
			Destination: s.Destination(pc.rec), PastedBy: g.Act.Consumer}
		if s.sealing == nil {
			s.reportCredential(c, Committed{}, refuse(brokerlocal.CodeSealMismatch, ""))
			return nil, &grant.Error{Code: grant.RefusalSealMismatch}
		}
		secret, err := s.unseal(pc.rec, pc.slot, pc.number, pc.sealed)
		if err != nil {
			s.reportCredential(c, Committed{}, refuse(brokerlocal.CodeSealMismatch, ""))
			return nil, &grant.Error{Code: grant.RefusalSealMismatch}
		}
		if brokerlocal.IsAppSlot(slot) {
			a, err := brokerlocal.DecodeAppCredential(secret)
			clear(secret)
			if err != nil {
				s.reportCredential(c, Committed{}, refuse(brokerlocal.CodeInvalidObject, "app credential"))
				return nil, &grant.Error{Code: grant.RefusalRequestMismatch, Reason: "not an app credential"}
			}
			secret, c.Kind, c.ClientID = a.Secret, store.KindApp, a.ClientID
		}
		id := store.NewEntryID(pc.sealed)
		s.mu.Lock()
		by := s.numbered(g.Con, slot, pc.number, a.GetChangeId(), id)
		s.mu.Unlock()
		entry, err := s.st.TakeEntry(g.Con, slot, a.GetChangeId(), id, by)
		if err != nil {
			clear(secret)
			code := grant.RefusalStoreUnavailable
			switch {
			case errors.Is(err, store.ErrEntryUsed):
				code = brokerlocal.CodeEntryUsed
			case errors.Is(err, store.ErrEntryEnded):
				code = brokerlocal.CodeEntryEnded
			}
			err = refuse(code, "")
			s.reportCredential(c, Committed{}, err)
			return nil, credentialRefusal(err)
		}
		if entry.Stored {
			clear(secret)
			res, err := s.storedBefore(ctx, g.Con, slot)
			if err != nil {
				return nil, credentialRefusal(err)
			}
			return s.Result(g.Con, res), nil
		}
		c.entry, c.number = &id, entry.Number
		c.Secret = secret
		res, err := s.commit(ctx, c)
		clear(secret)
		if err != nil {
			// The same change can run twice at once, when it is repeated before its answer came. If the other one has stored it,
			// that is this one's answer too.
			if e, eerr := s.st.TakeEntry(g.Con, slot, a.GetChangeId(), id, by); eerr == nil && e.Stored {
				if res, err = s.storedBefore(ctx, g.Con, slot); err == nil {
					return s.Result(g.Con, res), nil
				}
			}
		}
		if errors.Is(err, errDestination) {
			// The connection moved while the change was held: to the person who typed the credential that is the same as
			// a move before it arrived.
			err = refuse(brokerlocal.CodeSealMismatch, "")
		}
		s.reportCredential(c, res, err)
		if err != nil {
			return nil, credentialRefusal(err)
		}
		return s.Result(g.Con, res), nil
	case OpCheck:
		res, err := s.Check(ctx, g.Con, slot)
		if err != nil {
			return nil, credentialRefusal(err)
		}
		return s.Result(g.Con, res), nil
	default:
		return nil, &grant.Error{Code: grant.RefusalLocalOnly, Reason: "credential op not allowed over the tunnel"}
	}
}

// storedBefore is the answer to a change that is repeated after its credential was stored: that credential, as a check sees it.
// A check that fails now doesn't undo it, so then the answer is what the store knows.
func (s *State) storedBefore(ctx context.Context, con, slot string) (Committed, error) {
	if !brokerlocal.IsAppSlot(slot) {
		if res, err := s.Check(ctx, con, slot); err == nil {
			return res, nil
		}
	}
	var res Committed
	err := s.st.View(func(tx *store.Tx) error {
		rec, _, err := tx.Record(con)
		if err != nil {
			return err
		}
		m, ok, err := tx.CredentialMeta(con, slot)
		if err == nil && !ok {
			err = store.ErrNotFound
		}
		res = Committed{Version: m.Version, Revision: m.Revision, Scopes: m.Scopes, Expires: m.ExpiresAt, ClientID: m.ClientID}
		if slot == brokerlocal.SlotDefault {
			res.Account.ID = rec.Account
		}
		return err
	})
	if err != nil {
		return Committed{}, refuse(grant.RefusalStoreUnavailable, "")
	}
	return res, nil
}

// unseal opens a blob sealed for slot of rec, at the destination rec has.
func (s *State) unseal(rec brokerlocal.ConnectionRecord, slot string, number, sealed []byte) ([]byte, error) {
	return hpke.OpenEntry(s.sealing, number, s.workspace, s.broker, rec.ID, slot, s.Destination(rec), sealed)
}

// credentialRefusal is a credential action's refusal over the tunnel: the grant refusal code, with the change's
// reason only for endpoint_unreachable (the endpoint and how it failed, from the broker's own config and dial) and
// credential_moved (the servers, from its own records): the result's refusal_detail.
func credentialRefusal(err error) *grant.Error {
	code := grantRefusal(err)
	if code == grant.RefusalEndpointUnreachable || code == grant.RefusalCredentialMoved {
		return &grant.Error{Code: code, Reason: ReasonOf(err)}
	}
	return &grant.Error{Code: code}
}

func slotOf(slot string) string {
	if slot == "" {
		return brokerlocal.SlotDefault
	}
	return slot
}

// Result builds a CredentialResult (metadata only) with the app client id when the connection has one.
func (s *State) Result(con string, c Committed) *brokerv1.CredentialResult {
	r := &brokerv1.CredentialResult{AccountId: c.Account.ID, AccountLabel: c.Account.Label, AccountKind: c.Account.Kind,
		AccountContext: c.Account.Context, AccountAdmin: c.Account.Admin, Scopes: c.Scopes, NoScopes: brokerlocal.NoScopes(c.Scopes),
		AccountActsAs: c.Account.ActsAs, AccountWas: c.AccountWas, AccountActsAsWas: c.ActsAsWas,
		ClientId: c.ClientID, Revision: c.Revision, Generation: c.Generation}
	_ = s.st.View(func(tx *store.Tx) error {
		if rec, ok, err := tx.Record(con); err == nil && ok && rec.Account == c.Account.ID {
			r.AccountIdSteady = s.accountIDSteady(tx, rec)
		}
		return nil
	})
	if !c.Expires.IsZero() {
		r.ExpiresAtUnix = c.Expires.Unix()
	}
	if r.ClientId == "" {
		_ = s.st.View(func(tx *store.Tx) error {
			if m, ok, err := tx.CredentialMeta(con, brokerlocal.SlotApp); err == nil && ok {
				r.ClientId = m.ClientID
			}
			return nil
		})
	}
	return r
}

// accountIDSteady says whether rec's account id is the account's own, where only the broker can tell (manifest
// account.steady); nil where it can't tell either, or the gateway knows it from the manifest.
func (s *State) accountIDSteady(tx *store.Tx, rec brokerlocal.ConnectionRecord) *bool {
	m, ok := s.ms.Get(rec.Connector, rec.Major)
	if !ok || m.Manifest.Account == nil || rec.Account == "" {
		return nil
	}
	var steady bool
	switch m.Manifest.Account.Steady {
	case manifest.SteadyStableID:
		if tx.PinIsGiven(rec.ID) {
			return nil // the operator's text, which no answer of the service has shown to be an id of either form
		}
		steady = tx.PinIsStable(rec.ID)
	case manifest.SteadySignIn:
		if c, ok, err := tx.CredentialMeta(rec.ID, brokerlocal.SlotDefault); err != nil || !ok || c.Kind != store.KindOAuth2 {
			return nil
		}
		steady = true
	default:
		return nil
	}
	return &steady
}

// Check probes the stored credential of a slot and compares the account with the pin (06 Identity probe: "and on
// check"). Nothing is stored but an OAuth credential's renewal (the renewer commits it, as before a call). The slot
// must be one of the connection's and not "app": the OAuth client secret is never sent as a bearer credential (06
// OAuth apps). A slot without a credential answers change_required. When the connection or its credential changed meanwhile,
// a refusal says nothing of what is there now, so it is request_mismatch.
func (s *State) Check(ctx context.Context, con, slot string) (Committed, error) {
	var of checkedState
	res, err := s.check(ctx, con, slot, &of)
	if err != nil && s.overtaken(con, slot, of) {
		return Committed{}, refuse(grant.RefusalRequestMismatch, "the connection or its credential changed meanwhile: check again")
	}
	return res, err
}

// checkedState is what a check looked at.
type checkedState struct {
	rec  brokerlocal.ConnectionRecord // without an id until the check has come to the credential
	cred [32]byte                     // its fingerprint, zero for an empty slot
}

// overtaken reports whether con goes elsewhere, has another account or has another credential in slot than a check saw.
func (s *State) overtaken(con, slot string, of checkedState) (changed bool) {
	if of.rec.ID == "" {
		return false
	}
	_ = s.st.View(func(tx *store.Tx) error {
		now, ok, err := tx.Record(con)
		if err != nil {
			return err
		}
		m, _, err := tx.CredentialMeta(con, slot)
		changed = err == nil && (!ok || !SameDestination(of.rec, now) || now.Account != of.rec.Account ||
			now.AccountActsAs != of.rec.AccountActsAs || m.Fingerprint != of.cred)
		return err
	})
	return changed
}

func (s *State) check(ctx context.Context, con, slot string, of *checkedState) (Committed, error) {
	rec, ok, err := s.Record(con)
	if err != nil {
		return Committed{}, refuse(grant.RefusalStoreUnavailable, "")
	}
	if !ok {
		return Committed{}, refuse(grant.RefusalConnectionUnknown, "")
	}
	if brokerlocal.IsAppSlot(slot) {
		return Committed{}, refuse(brokerlocal.CodeAppSecretLocalOnly, "")
	}
	if !slices.Contains(rec.Slots, slot) {
		return Committed{}, refuse(grant.RefusalRequestMismatch, "slot")
	}
	m, ok := s.ms.Get(rec.Connector, rec.Major)
	if !ok || m.Manifest.Account == nil {
		return Committed{}, refuse(brokerlocal.CodeAccountProbeFailed, "connector declares no identity probe")
	}
	cred, err := s.st.Credential(ctx, con, slot)
	if errors.Is(err, store.ErrNotFound) {
		of.rec = rec
		return Committed{}, refuse(grant.RefusalChangeRequired, "no credential in the slot")
	}
	if err != nil {
		return Committed{}, refuse(grant.RefusalStoreUnavailable, "")
	}
	of.rec, of.cred = rec, cred.Fingerprint
	// An OAuth access token lives an hour at most services (Google): probe with the renewed one, as a call would,
	// so a check reports a refresh token the service no longer accepts, not an expired access token.
	if r := s.renewer.Load(); r != nil && cred.Kind == store.KindOAuth2 {
		cred.Secret.Clear()
		cred, err = (*r)(ctx, con, slot)
		var rr *RenewRefused
		why, moved := MovedReason(err)
		switch {
		case errors.As(err, &rr):
			return Committed{}, refuse(rr.Code, "")
		case moved: // the app's secret, which the renewal needs
			return Committed{}, refuse(grant.RefusalCredentialMoved, why)
		case err != nil:
			return Committed{}, refuse(brokerlocal.CodeAccountProbeFailed, "the credential could not be renewed")
		}
		of.cred = cred.Fingerprint
	}
	defer cred.Secret.Clear()
	// The connection can move while the credential is renewed, and then hold another host's: don't try that here.
	if now, ok, err := s.Record(con); err != nil {
		return Committed{}, refuse(grant.RefusalStoreUnavailable, "")
	} else if !ok || !SameDestination(rec, now) {
		return Committed{}, destinationChanged()
	}
	if err := CheckServers(m.Manifest, rec, cred.Meta()); err != nil {
		return Committed{}, refuse(grant.RefusalCredentialMoved, err.Error())
	}
	// Renewed or not, the row may be from before sign-ins kept only known names. An MCP server's have no list, and its next
	// renewal checks them.
	if cred.Kind == store.KindOAuth2 && !ownMCPSlot(m.Manifest, slot) {
		cred.Scopes = m.Manifest.ShownScopes(cred.Scopes)
	}
	if ownMCPSlot(m.Manifest, slot) { // as when it was stored: no probe is for it
		return Committed{Version: cred.Version, Scopes: cred.Scopes, Expires: cred.ExpiresAt, ClientID: cred.ClientID}, nil
	}
	req := ProbeRequest{Record: rec, Manifest: m.Manifest, Slot: slot, Credential: cred}
	if st, ok := SocketSlot(m.Manifest, slot); ok {
		req.Stream = &st
		if _, err := s.prober.Probe(ctx, req); err != nil {
			return Committed{}, probeRefusal(err)
		}
		return Committed{Version: cred.Version, Revision: cred.Revision, Scopes: cred.Scopes, Expires: cred.ExpiresAt,
			ClientID: cred.ClientID, Generation: cred.Generation}, nil
	}
	acct, err := s.prober.Probe(ctx, req)
	if err != nil {
		return Committed{}, probeRefusal(err)
	}
	if acct.ID == "" {
		return Committed{}, refuse(brokerlocal.CodeAccountProbeFailed, "")
	}
	if rec.Account != "" && acct.ID != rec.Account && acct.Earlier != rec.Account {
		return Committed{}, refuse(brokerlocal.CodeAccountMismatch, "")
	}
	if acct.ActsAsFixed && rec.Account == acct.ID && rec.AccountActsAs != "" && rec.AccountActsAs != acct.ActsAs {
		return Committed{}, refuse(brokerlocal.CodeAccountRenamed, "")
	}
	res := Committed{Account: acct, Version: cred.Version, Revision: cred.Revision, Scopes: cred.Scopes,
		Expires: cred.ExpiresAt, ClientID: cred.ClientID, Generation: cred.Generation}
	if acct.Earlier != "" && rec.Account == acct.Earlier || unnamed(rec, acct) || s.pinIsGiven(con) {
		if err := s.checkMovesPin(rec, acct, &res); err != nil {
			return Committed{}, err
		}
		return res, nil
	}
	// The answer is about the server and the account of before the probe: beside those of now, the gateway would show
	// another person's account.
	now, ok, err := s.Record(con)
	switch {
	case err != nil:
		return Committed{}, refuse(grant.RefusalStoreUnavailable, "")
	case !ok || !SameDestination(rec, now):
		return Committed{}, destinationChanged()
	case now.Account != rec.Account && now.Account != acct.ID:
		return Committed{}, accountChanged()
	}
	return res, nil
}

// unnamed reports whether rec pins the account without the id rules name it by: the operator gave the stable id by hand.
func unnamed(rec brokerlocal.ConnectionRecord, acct Account) bool {
	return acct.ActsAsFixed && rec.Account == acct.ID && rec.AccountActsAs == ""
}

// pinIsGiven reports whether only the operator's order says which account con is pinned to.
func (s *State) pinIsGiven(con string) (given bool) {
	_ = s.st.View(func(tx *store.Tx) error { given = tx.PinIsGiven(con); return nil })
	return given
}

func accountChanged() *ChangeError {
	return refuse(grant.RefusalRequestMismatch, "the connection's account changed meanwhile: check again")
}

// checkMovesPin is the one change a check makes: the pin of the account it has just found moves to the manifest's
// account.stable_id, with the id rules name it by, and the gateway is told of the new record. A pin the operator gave, which
// names the account already, is confirmed, so that it is no longer the operator's word alone.
func (s *State) checkMovesPin(rec brokerlocal.ConnectionRecord, acct Account, res *Committed) error {
	err := s.update(func(tx *store.Tx) error {
		cur, ok, err := tx.Record(rec.ID)
		if err != nil {
			return err
		}
		if !ok || !SameDestination(rec, cur) {
			return destinationChanged()
		}
		switch {
		case unnamed(cur, acct):
		case cur.Account == acct.ID && (!acct.ActsAsFixed || cur.AccountActsAs == acct.ActsAs): // only confirms it
		case cur.Account == acct.Earlier:
			if err := s.mayMove(tx, cur, acct, true); err != nil {
				return err
			}
		case cur.Account == acct.ID && (!acct.ActsAsFixed || cur.AccountActsAs == acct.ActsAs): // a sign-in moved it meanwhile
			return nil
		default:
			return accountChanged()
		}
		next, err := s.moveToStableID(tx, cur, acct)
		if err != nil {
			return err
		}
		if err := s.knowAccount(tx, next, acct.Earlier, !acct.ActsAsFixed || cur.Account == acct.Earlier); err != nil {
			return err
		}
		if s.st.Managed() {
			k, err := s.accountKeys(tx, next)
			if err != nil {
				return err
			}
			// The credential is in place already, so a full lock on the account doesn't refuse it.
			if next, err = s.activate(tx, next, SourceLocal, k); err != nil {
				return err
			}
		}
		if !recordChanged(cur, next) {
			return nil
		}
		if err := tx.PutRecord(next); err != nil {
			return err
		}
		if res.Record, err = brokerlocal.Marshal(next); err != nil {
			return err
		}
		res.RecordRevision = tx.RecordRevision()
		if cur.Account != acct.ID {
			res.AccountWas = cur.Account
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceTunnel, Kind: brokerlocal.KindConnection, ID: cur.ID,
			PrevDigest: recordDigest(cur), NewDigest: recordDigest(next), Outcome: brokerlocal.OutcomeApplied})
	})
	if err != nil {
		if Code(err) != "" {
			return err
		}
		return refuse(grant.RefusalStoreUnavailable, "")
	}
	if res.Record == nil {
		return nil
	}
	s.mu.Lock()
	s.queue(&brokerv1.ChangeOutcome{Status: brokerlocal.OutcomeApplied, Kind: KindCredential, Id: rec.ID, Object: res.Record,
		RecordRevision: res.RecordRevision, AccountLabel: acct.Label, AccountKind: acct.Kind, AccountContext: acct.Context, AccountAdmin: acct.Admin,
		AccountActsAs: acct.ActsAs, CredentialRevision: res.Revision})
	s.mu.Unlock()
	return nil
}
