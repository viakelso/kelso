package state

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// The Local* methods are the broker's local operator (`kelso-broker connection|ceiling|settings|credential …`,
// 06 Who can change it). They may widen anything. Each change is logged with source "local" and reported to the
// gateway in the next StateReport as applied_locally, with the stored object; errors are *ChangeError.

// LocalConnection is `kelso-broker connection add`.
type LocalConnection struct {
	Connector          string
	Major              uint
	Config             map[string]string // fence-shaping values only
	Scope              string            // "shared" (default) or "personal"
	Owner              string            // "usr_…" for personal connections
	Ceiling            *brokerlocal.Ceiling
	AllowSharedAccount bool
	Label              string // reported to the gateway for adoption
	Preset             string // reported to the gateway as a hint
}

// LocalAddConnection creates a connection record with a fresh id. The fence and slots are derived from the
// manifest and config; the ceiling is the operator's (the default creation cap when nil).
func (s *State) LocalAddConnection(_ context.Context, lc LocalConnection) (brokerlocal.ConnectionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.ms.Get(lc.Connector, lc.Major)
	if !ok {
		return brokerlocal.ConnectionRecord{}, refuse(brokerlocal.CodeManifestUnknown, "")
	}
	if err := manifest.CheckConfig(m.Manifest, lc.Config); err != nil {
		return brokerlocal.ConnectionRecord{}, refuse(brokerlocal.CodeInvalidObject, "config")
	}
	fence, err := manifest.ResolveFence(m.Manifest, lc.Config)
	if err != nil {
		return brokerlocal.ConnectionRecord{}, refuse(brokerlocal.CodeInvalidObject, "config")
	}
	ceiling := brokerlocal.DefaultCreationCap()
	if lc.Ceiling != nil {
		ceiling = *lc.Ceiling
	}
	scope := lc.Scope
	if scope == "" {
		scope = brokerlocal.ScopeShared
	}
	if scope == brokerlocal.ScopePersonal && lc.Owner != "" {
		// The personal binding shows in the ceiling too (14); ceiling.Check enforces it either way.
		ceiling.RootPrincipals = []string{lc.Owner}
	}
	if err := s.fileFieldsAllowed(ceiling); err != nil {
		return brokerlocal.ConnectionRecord{}, err
	}
	rec := brokerlocal.ConnectionRecord{V: brokerlocal.Version, Connector: lc.Connector, Major: lc.Major,
		Config: maps.Clone(lc.Config), Fence: fence, Slots: manifest.Slots(m.Manifest), Scope: scope, Owner: lc.Owner,
		Ceiling: ceiling, Status: brokerlocal.StatusActive}
	if rec.Config == nil {
		rec.Config = map[string]string{}
	}
	if lc.AllowSharedAccount {
		t := true
		rec.AllowSharedAccount = &t
	}
	revision, err := s.updateRecord(func(tx *store.Tx) error {
		for {
			rec.ID = newConnectionID()
			if !tx.IDUsed(rec.ID) {
				break
			}
		}
		if err := tx.PutRecord(rec); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "record")
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindConnection,
			ID: rec.ID, NewDigest: recordDigest(rec), Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	if err != nil {
		return brokerlocal.ConnectionRecord{}, err
	}
	s.queueLocal(KindCreate, rec, revision, lc.Label, lc.Preset)
	return rec, nil
}

// queueLocal reports a local record change. Callers hold s.mu.
func (s *State) queueLocal(k brokerv1.ChangeProposal_Kind, rec brokerlocal.ConnectionRecord, revision int64, label, preset string) {
	obj, _ := brokerlocal.Marshal(rec)
	s.queue(&brokerv1.ChangeOutcome{Status: brokerlocal.OutcomeAppliedLocally, Kind: k, Id: rec.ID, Object: obj,
		RecordRevision: revision, Label: label, Preset: preset})
}

// LocalEdit is `kelso-broker connection set` and `ceiling apply`: every non-nil field replaces the stored one.
type LocalEdit struct {
	Config             map[string]string    // re-derives the fence
	Ceiling            *brokerlocal.Ceiling // `ceiling apply`
	AllowChanges       bool                 // `ceiling apply --allow-changes`: opens the stored ceiling, keeping its other limits
	Status             *string              // active | disabled
	Account            *string              // move the account pin ("" removes it); `connection set --account`
	AllowSharedAccount *bool
	Scope              *string
	Owner              *string
	FileHosts          *[]brokerlocal.FenceEntry // `connection set --file-host`; replaces the ceiling's file_hosts
}

// LocalEditConnection changes a connection record as the local operator. Moving the connection to another instance (a
// new host in its config) needs the account named with it (accountStays). Moving the account pin or the instance
// re-keys the account index; a pin on an account another
// connection holds on that instance needs AllowSharedAccount on this connection.
func (s *State) LocalEditConnection(_ context.Context, id string, e LocalEdit) (brokerlocal.ConnectionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var next brokerlocal.ConnectionRecord
	ceilingSet := e.Ceiling != nil || e.AllowChanges
	revision, err := s.updateRecord(func(tx *store.Tx) error {
		prev, ok, err := tx.Record(id)
		if err != nil {
			return err
		}
		if !ok {
			return refuse(brokerlocal.CodeInvalidObject, "unknown connection")
		}
		next = prev
		if e.Config != nil {
			m, ok := s.ms.Get(prev.Connector, prev.Major)
			if !ok {
				return refuse(brokerlocal.CodeManifestUnknown, "")
			}
			if err := manifest.CheckConfig(m.Manifest, e.Config); err != nil {
				return refuse(brokerlocal.CodeInvalidObject, "config")
			}
			fence, err := manifest.ResolveFence(m.Manifest, e.Config)
			if err != nil {
				return refuse(brokerlocal.CodeInvalidObject, "config")
			}
			next.Config, next.Fence = maps.Clone(e.Config), fence
			if slot := s.signInMoved(tx, prev, next); slot != "" {
				again := "then make this change"
				if e.Account == nil && s.accountStays(prev, next) != nil {
					again += " with --account ''"
				}
				return refuse(brokerlocal.CodeInvalidObject, "slot "+slot+" holds a sign-in made for the servers it reaches now: kelso-broker credential delete first, "+again)
			}
			if e.Account == nil {
				if err := s.accountStays(prev, next); err != nil {
					return err
				}
			}
		}
		if e.Ceiling != nil {
			next.Ceiling = *e.Ceiling
		}
		if e.AllowChanges {
			if err := allowChanges(tx, &next.Ceiling); err != nil {
				return err
			}
		}
		if e.FileHosts != nil {
			next.Ceiling.FileHosts = *e.FileHosts
		}
		if e.Status != nil {
			next.Status = *e.Status
		}
		if e.Scope != nil {
			next.Scope = *e.Scope
		}
		if e.Owner != nil {
			next.Owner = *e.Owner
		}
		if e.AllowSharedAccount != nil {
			v := *e.AllowSharedAccount
			next.AllowSharedAccount = &v
		}
		if e.Account != nil {
			next.Account, next.AccountActsAs = s.givenAccount(next, *e.Account), ""
		}
		if err := s.fileFieldsAllowed(prev.Ceiling, next.Ceiling); err != nil && (!brokerlocal.HasFileFields(prev.Ceiling) || !onlyNarrows(prev, next)) {
			return err
		}
		if ceilingSet || e.FileHosts != nil {
			// 27 Locks: the host too stays within a lock until it clears it, so the lock says what it promises.
			m, err := managementIn(tx)
			if err != nil {
				return err
			}
			if l, ok := m.Lock(id); ok {
				if ok, why := brokerlocal.WithinLock(l, next.Ceiling); !ok {
					return refuse(brokerlocal.CodeCeilingLocked, why+": kelso-broker lock clear "+id+" first")
				}
			}
		}
		if err := s.rekeyAccount(tx, prev, next); err != nil {
			return err
		}
		if err := tx.PutRecord(next); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "record")
		}
		if e.Account != nil {
			if err := tx.SetPinGiven(id); err != nil {
				return err
			}
		}
		if ceilingSet || e.FileHosts != nil {
			if err := s.hostChangedCeiling(tx, next, e); err != nil {
				return err
			}
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindConnection,
			ID: id, PrevDigest: recordDigest(prev), NewDigest: recordDigest(next), Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	if err != nil {
		return brokerlocal.ConnectionRecord{}, err
	}
	s.queueLocal(KindNarrow, next, revision, "", "")
	return next, nil
}

// allowChanges opens c for changes, uploads included. Uploads need a second slot, so with a concurrency of 1 files stay as
// they are. While files are off the gateway may have staged any max_file_bytes (25 Narrowing), so the size then comes from
// the cap this host set for new connections.
func allowChanges(tx *store.Tx, c *brokerlocal.Ceiling) error {
	brokerlocal.AllowChanges(c)
	if c.Rate.Concurrency < ceiling.MinFileConcurrency {
		return nil
	}
	if !brokerlocal.FilesAllowRead(*c) {
		st, _, err := tx.Settings()
		if err != nil {
			return err
		}
		c.MaxFileBytes = st.CreationCap.MaxFileBytes
	}
	c.Files = brokerlocal.TierAllow
	return nil
}

// givenAccount is an account id the operator gave, in the form the identity probe gives it.
func (s *State) givenAccount(rec brokerlocal.ConnectionRecord, id string) string {
	if m, ok := s.ms.Get(rec.Connector, rec.Major); ok && m.Manifest.Account != nil && m.Manifest.Account.Lower {
		return strings.ToLower(id)
	}
	return id
}

// signInMoved returns a slot whose stored OAuth sign-in the config change from prev to next would send to another server
// (host and port, file hosts included), or "". A sign-in's token is one service's; unlike a token the operator pastes,
// nobody chose it for the new host.
func (s *State) signInMoved(tx *store.Tx, prev, next brokerlocal.ConnectionRecord) string {
	for _, c := range tx.Credentials(prev.ID) {
		if c.Kind == store.KindOAuth2 && len(next.ServersBeyond(c.Slot, s.files(next), prev.Servers(c.Slot, s.files(prev)))) > 0 {
			return c.Slot
		}
	}
	return ""
}

// LocalUpgradeConnection moves a connection to another major of its connector (`connection upgrade`), re-deriving
// fence and slots. Credentials and the account pin stay; account moves the pin ("" removes it) and is needed when the
// new major puts the account on another instance (accountStays).
func (s *State) LocalUpgradeConnection(ctx context.Context, id string, major uint, account *string) (brokerlocal.ConnectionRecord, error) {
	defer s.destroyRetired(ctx) // after the unlock: the key backend may be slow
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endNumbers(id, "")
	var next brokerlocal.ConnectionRecord
	revision, err := s.updateRecord(func(tx *store.Tx) error {
		prev, ok, err := tx.Record(id)
		if err != nil {
			return err
		}
		if !ok {
			return refuse(brokerlocal.CodeInvalidObject, "unknown connection")
		}
		m, ok := s.ms.Get(prev.Connector, major)
		if !ok {
			return refuse(brokerlocal.CodeManifestUnknown, "")
		}
		fence, err := manifest.ResolveFence(m.Manifest, prev.Config)
		if err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "config")
		}
		next = prev
		next.Major, next.Fence, next.Slots = major, fence, manifest.Slots(m.Manifest)
		if account != nil {
			next.Account, next.AccountActsAs = s.givenAccount(next, *account), ""
		} else if err := s.accountStays(prev, next); err != nil {
			return err
		}
		if err := s.rekeyAccount(tx, prev, next); err != nil {
			return err
		}
		if err := tx.PutRecord(next); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "record")
		}
		if account != nil {
			if err := tx.SetPinGiven(id); err != nil {
				return err
			}
		}
		if err := tx.DeleteCredentials(id, next.Slots...); err != nil {
			return err
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindConnection,
			ID: id, PrevDigest: recordDigest(prev), NewDigest: recordDigest(next), Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	if err != nil {
		return brokerlocal.ConnectionRecord{}, err
	}
	s.queueLocal(KindNarrow, next, revision, "", "")
	return next, nil
}

// LocalDeleteConnection deletes a connection record, its credentials and its account index entry. Its id is never
// reused. The gateway sees it disappear from the next StateReport.
func (s *State) LocalDeleteConnection(ctx context.Context, id string) error {
	defer s.destroyRetired(ctx) // after the unlock: the key backend may be slow
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endNumbers(id, "")
	err := s.update(func(tx *store.Tx) error {
		prev, ok, err := tx.Record(id)
		if err != nil {
			return err
		}
		if !ok {
			return refuse(brokerlocal.CodeInvalidObject, "unknown connection")
		}
		if err := tx.DeleteRecord(id); err != nil {
			return err
		}
		if err := s.dropCopies(tx, id); err != nil {
			return err
		}
		if err := unlockDeleted(tx, id); err != nil { // 27: a deleted connection leaves the locks
			return err
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindConnection,
			ID: id, PrevDigest: recordDigest(prev), Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	if err != nil {
		return err
	}
	s.queue(&brokerv1.ChangeOutcome{Status: brokerlocal.OutcomeAppliedLocally, Kind: KindNarrow, Id: id})
	return nil
}

// LocalApplySettings replaces the broker settings (`settings apply`).
func (s *State) LocalApplySettings(ctx context.Context, next brokerlocal.BrokerSettings) error {
	_, err := s.LocalEditSettings(ctx, func(st *brokerlocal.BrokerSettings) bool {
		*st = next
		return true
	})
	return err
}

// LocalEditSettings changes the broker settings in place: edit gets the stored settings, inside the state's lock and
// the store transaction, so no settings change applied in between (an operator's `settings apply`, a narrowing from
// the gateway) is lost. edit returns false to leave them as they are; LocalEditSettings then reports false and logs
// nothing. A change is checked, logged and reported to the gateway like LocalApplySettings'.
func (s *State) LocalEditSettings(_ context.Context, edit func(*brokerlocal.BrokerSettings) bool) (bool, error) {
	return s.editSettings(edit, capAsItWas)
}

func (s *State) editSettings(edit func(*brokerlocal.BrokerSettings) bool, choice capChoice) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var next brokerlocal.BrokerSettings
	changed := false
	err := s.update(func(tx *store.Tx) error {
		prev, _, err := s.settingsNow(tx)
		if err != nil {
			return err
		}
		pd, _ := brokerlocal.SettingsDigest(prev.BrokerSettings) // before edit, which may change prev's slices through next
		next = prev.BrokerSettings
		if !edit(&next) {
			return nil
		}
		if prev, _, err = s.settingsNow(tx); err != nil { // read again: edit may have changed prev's slices through next
			return err
		}
		if choice == capApp {
			next.CreationCap = prev.app
		}
		// A store that goes on by its app's cap, or by it again, writes none down.
		asApp := s.appCap != nil && (choice == capApp || sameCap(next.CreationCap, prev.CreationCap))
		if err := s.fileFieldsAllowed(prev.CreationCap, next.CreationCap); err != nil && !asApp {
			if ok, _ := brokerlocal.SettingsNarrowing(prev.BrokerSettings, next); !ok || !brokerlocal.HasFileFields(prev.CreationCap) {
				return err
			}
		}
		if err := s.putSettings(tx, prev, next, SourceLocal, choice); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "settings")
		}
		changed = true
		nd, _ := brokerlocal.SettingsDigest(next)
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindSettings,
			ID: brokerlocal.SettingsID, PrevDigest: pd.SHA256[:], NewDigest: nd.SHA256[:],
			Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	if err != nil || !changed {
		return false, err
	}
	obj, _ := brokerlocal.Marshal(next)
	s.queue(&brokerv1.ChangeOutcome{Status: brokerlocal.OutcomeAppliedLocally, Kind: KindSettings,
		Id: brokerlocal.SettingsID, Object: obj})
	return true, nil
}

// LocalSetCredential is `kelso-broker credential set`: a credential typed on the broker host. Slot "app" takes the
// OAuth client id and secret; other slots run the identity probe like any credential.
func (s *State) LocalSetCredential(ctx context.Context, c Commit) (Committed, error) {
	c.Source, c.ChangeID = SourceLocal, ""
	return s.CommitCredential(ctx, c)
}

// LocalDeleteCredential destroys the secret in a slot (`credential delete`). The account pin stays.
func (s *State) LocalDeleteCredential(ctx context.Context, con, slot string) error {
	defer s.destroyRetired(ctx) // after the unlock: the key backend may be slow
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endNumbers(con, slot)
	var existed bool
	err := s.update(func(tx *store.Tx) error {
		rec, ok, err := tx.Record(con)
		if err != nil {
			return err
		}
		if !ok {
			return refuse(brokerlocal.CodeInvalidObject, "unknown connection")
		}
		if existed, err = tx.DeleteCredential(con, slot); err != nil || !existed {
			return err
		}
		if err := s.dropCopies(tx, con); err != nil {
			return err
		}
		d := recordDigest(rec)
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindCredential,
			ID: con, PrevDigest: d, NewDigest: d, Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	if err != nil {
		return err
	}
	if !existed {
		return refuse(brokerlocal.CodeInvalidObject, "no credential in this slot")
	}
	s.queue(&brokerv1.ChangeOutcome{Status: brokerlocal.OutcomeAppliedLocally, Kind: KindCredential, Id: con})
	return nil
}

// accountInstance is the instance a connection's account ids are numbered in (06 Account pin and the account index):
// "" when its manifest's fence takes no config, otherwise store.FenceInstance of the fence its config resolves to.
// It is derived from the config and the manifest, never from the stored fence, which the gateway may narrow.
func (s *State) accountInstance(r brokerlocal.ConnectionRecord) (string, error) {
	m, ok := s.ms.Get(r.Connector, r.Major)
	if !ok {
		return "", refuse(brokerlocal.CodeManifestUnknown, "")
	}
	if !manifest.TakesConfig(m.Manifest) {
		return "", nil
	}
	fence, err := manifest.ResolveFence(m.Manifest, r.Config)
	if err != nil {
		return "", refuse(brokerlocal.CodeInvalidObject, "config")
	}
	return store.FenceInstance(fence), nil
}

// accountStays refuses a change that would leave the pinned account beside another server (06 Account pin and the account
// index): the same id can be another person's there. A refresh needs no such check: it keeps config and major, and within a
// major a connector's server stays (manifest compat_account).
func (s *State) accountStays(prev, next brokerlocal.ConnectionRecord) error {
	if prev.Account == "" {
		return nil
	}
	to, err := s.accountInstance(next)
	if err != nil {
		return err
	}
	from, err := s.accountInstance(prev)
	if err != nil { // its major isn't loaded: the fence it had is what is known
		from = store.FenceInstance(prev.Fence)
	}
	if from == "" && to == "" { // no config in either fence: one service, wherever its API is
		return nil
	}
	from, to = cmp.Or(from, store.FenceInstance(prev.Fence)), cmp.Or(to, store.FenceInstance(next.Fence))
	if from == to {
		return nil
	}
	return refuse(brokerlocal.CodeInvalidObject, fmt.Sprintf("the pinned account %q is one of %s, and the connection would "+
		"go to %s: add --account '' to pin the account of the next credential, or --account <id> if you know its id there",
		prev.Account, from, to))
}

// rekeyAccount keeps the account index in step with a record change: when the pinned account or the connection's
// instance changes, the old entry goes and the new one is checked for another holder on the new instance (refused
// with account_pinned_elsewhere unless next allows sharing) and indexed. An edit that changes neither config,
// account nor major touches nothing and needs no manifest, so a connection whose manifest isn't loaded can still be
// disabled or narrowed; when the previous major's manifest is gone, the old entries are found by connection id
// (UnindexConnection) instead of by a recomputed key, so such a connection can still be upgraded.
func (s *State) rekeyAccount(tx *store.Tx, prev, next brokerlocal.ConnectionRecord) error {
	indexed, err := s.reindexAccount(tx, prev, next)
	if err != nil || !indexed || !s.st.Managed() {
		return err
	}
	// A lock set before the pin goes with the account too.
	m, err := managementIn(tx)
	if err != nil {
		return err
	}
	if l, ok := m.Lock(next.ID); ok {
		return s.lockAccount(tx, next, l)
	}
	return nil
}

// reindexAccount is rekeyAccount without the connection's lock, for a pin that moves to another id of the same account:
// what locks the account is its already (knowAccount). indexed: next has a new index entry.
func (s *State) reindexAccount(tx *store.Tx, prev, next brokerlocal.ConnectionRecord) (indexed bool, err error) {
	if prev.Account == next.Account && prev.Major == next.Major && maps.Equal(prev.Config, next.Config) {
		return false, nil
	}
	var newI string
	if next.Account != "" {
		var err error
		if newI, err = s.accountInstance(next); err != nil {
			return false, err
		}
	}
	stable := prev.Account == next.Account && tx.PinIsStable(prev.ID)
	oldI, oldErr := "", error(nil)
	if prev.Account != "" {
		oldI, oldErr = s.accountInstance(prev)
		if oldErr == nil && oldI == newI && prev.Account == next.Account {
			return false, nil
		}
		if oldErr != nil {
			if err := tx.UnindexConnection(prev.ID); err != nil {
				return false, err
			}
		} else if err := tx.UnindexAccountAt(prev.Connector, oldI, prev.Account, prev.ID); err != nil {
			return false, err
		}
	}
	if next.Account == "" {
		return false, nil
	}
	shared := next.AllowSharedAccount != nil && *next.AllowSharedAccount
	for _, h := range tx.AccountHoldersAt(next.Connector, newI, next.Account) {
		if h != next.ID && !shared {
			return false, refuse(brokerlocal.CodeAccountPinnedElsewhere, h)
		}
	}
	if err := tx.IndexAccountAt(next.Connector, newI, next.Account, next.ID); err != nil {
		return false, refuse(brokerlocal.CodeInvalidObject, "account")
	}
	if stable {
		if err := tx.SetPinStable(next.ID); err != nil {
			return false, err
		}
	}
	return true, nil
}

// SetGatewayFileProtocol records the Welcome.file_protocol of the broker's current gateway session.
func (s *State) SetGatewayFileProtocol(v uint32) { s.gwFileProtocol.Store(v) }

// GatewayFileProtocol is the Welcome.file_protocol of the current gateway session (0 before the first Welcome).
func (s *State) GatewayFileProtocol() uint32 { return s.gwFileProtocol.Load() }

// gatewayDecodesFiles reports whether the gateway of the current session announced the file protocol.
func (s *State) gatewayDecodesFiles() bool { return s.gwFileProtocol.Load() >= grant.FileProtocol }

// onlyNarrows reports whether a local change takes away and gives nothing. Unlike a change over the tunnel it may also
// withdraw allow_shared_account.
func onlyNarrows(prev, next brokerlocal.ConnectionRecord) bool {
	if next.AllowSharedAccount == nil || !*next.AllowSharedAccount {
		prev.AllowSharedAccount = next.AllowSharedAccount
	}
	ok, _ := brokerlocal.IsNarrowing(prev, next)
	return ok
}

// fileFieldsAllowed refuses a local change with file fields in one of the ceilings (before, after) while the gateway of the
// current session doesn't announce Welcome.file_protocol: a gateway before file support decodes records strictly, so it
// couldn't mirror the record, the connection couldn't be adopted, and the gateway's next narrowing, built from its
// stale copy, would turn files off (25 Broker-local state; upgrade every gateway instance first). Before the first
// Welcome of a run nothing is announced, nor while the broker is stopped. So the callers let a change through that only
// narrows what has file fields already: the gateway loses no copy by it, and the operator can always disable a connection.
// Dropping the fields is no way around this: without them a ceiling allows reading files up to the manifest's size.
func (s *State) fileFieldsAllowed(ceilings ...brokerlocal.Ceiling) error {
	if s.gatewayDecodesFiles() || !slices.ContainsFunc(ceilings, brokerlocal.HasFileFields) {
		return nil
	}
	return refuse(brokerlocal.CodeGatewayUpgradeNeeded,
		"file fields need a gateway that speaks the file protocol (upgrade every gateway instance first, then reconnect)")
}

// carriesFileFields reports whether a change outcome's object (a connection record or the settings) has file fields.
func carriesFileFields(o *brokerv1.ChangeOutcome) bool {
	if len(o.GetObject()) == 0 {
		return false
	}
	if o.GetKind() == KindSettings {
		st, err := brokerlocal.DecodeSettings(o.GetObject())
		return err == nil && brokerlocal.HasFileFields(st.CreationCap)
	}
	r, err := brokerlocal.DecodeRecord(o.GetObject())
	return err == nil && brokerlocal.HasFileFields(r.Ceiling)
}
