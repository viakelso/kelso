package state

import (
	"errors"
	"maps"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// Management (27 Broker management modes and locks, ADR-0039): how much of the broker the gateway may manage. The
// object lives in the store's meta beside the approver pins, outside the records and the settings the tunnel
// changes, and only the local operator changes it (`kelso-broker manage …`, `kelso-broker lock …`). The broker
// enforces it on every tunnel change.

// metaManagement is the store meta key of the management object (dCBOR management).
const metaManagement = "management"

// ErrManagementUnreadable means the stored management object doesn't decode (damaged, or written by a newer
// broker). The tunnel then gets the strictest answer, and the host resets it with `kelso-broker manage reset`.
var ErrManagementUnreadable = errors.New("state: the stored management object doesn't decode: kelso-broker manage reset --mode <mode>")

// Management returns the broker's management object; the default (remote, nothing locked) when the host never set
// one, and ErrManagementUnreadable when the stored one doesn't decode.
func (s *State) Management() (brokerlocal.Management, error) {
	var m brokerlocal.Management
	err := s.st.View(func(tx *store.Tx) error {
		var err error
		m, err = managementIn(tx)
		return err
	})
	return m, err
}

// managementIn reads the management object inside a transaction.
func managementIn(tx *store.Tx) (brokerlocal.Management, error) {
	b := tx.Meta(metaManagement)
	if len(b) == 0 {
		return brokerlocal.DefaultManagement(), nil
	}
	m, err := brokerlocal.DecodeManagement(b)
	if err != nil {
		return brokerlocal.Management{}, ErrManagementUnreadable
	}
	return m, nil
}

// tunnelManagement is the management a tunnel change is checked against: the stored object, or, when it doesn't
// decode, local mode with every connection fully locked, the strictest reading (fail closed).
func (s *State) tunnelManagement(tx *store.Tx) brokerlocal.Management {
	m, err := managementIn(tx)
	if err == nil {
		return m
	}
	strict := brokerlocal.Management{V: brokerlocal.Version, Mode: brokerlocal.ModeLocal, Locks: map[string]brokerlocal.Lock{}}
	recs, _ := tx.Records() // a failed read leaves no lock to report, still local: nothing is created or put
	for _, r := range recs {
		strict.Locks[r.ID] = brokerlocal.Lock{Max: r.Ceiling, Full: true}
	}
	return strict
}

// SetMode sets the broker's management mode as the local operator. It reports whether the mode changed.
func (s *State) SetMode(mode string) (bool, error) {
	if !brokerlocal.ValidMode(mode) {
		return false, refuse(brokerlocal.CodeInvalidObject, "mode: remote, confirmed or local")
	}
	return s.changeManagement(func(_ *store.Tx, m *brokerlocal.Management) error {
		m.Mode = mode
		return nil
	})
}

// ResetManagement replaces the stored management object, readable or not, with mode and no locks, as the local
// operator. It is the way out of an unreadable object; the change log records it.
func (s *State) ResetManagement(mode string) error {
	if !brokerlocal.ValidMode(mode) {
		return refuse(brokerlocal.CodeInvalidObject, "mode: remote, confirmed or local")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.update(func(tx *store.Tx) error {
		var pd []byte
		if prev, err := managementIn(tx); err == nil {
			pd, _ = brokerlocal.ManagementDigest(prev)
		}
		next := brokerlocal.Management{V: brokerlocal.Version, Mode: mode, Locks: map[string]brokerlocal.Lock{}}
		b, err := brokerlocal.MarshalManagement(next)
		if err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "management")
		}
		nd, _ := brokerlocal.ManagementDigest(next)
		if err := tx.PutMeta(metaManagement, b); err != nil {
			return err
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindSettings,
			ID: brokerlocal.ManagementID, PrevDigest: pd, NewDigest: nd, Outcome: brokerlocal.OutcomeAppliedLocally})
	})
}

// LockOptions is a lock the local operator sets: the current ceiling lowered by Access, Raw and MCP when given
// ("read", "deny", "deny"), as the maximum; Full freezes the credential too.
type LockOptions struct {
	Access, Raw, MCP string
	Full             bool
}

// SetLock locks connection con at a ceiling-shaped maximum as the local operator: the record's current ceiling,
// lowered as opts says. A record above the new maximum is narrowed to it in the same change. It returns the lock.
func (s *State) SetLock(con string, opts LockOptions) (brokerlocal.Lock, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var lock brokerlocal.Lock
	var narrowed *brokerlocal.ConnectionRecord
	var revision int64
	changed, err := s.manage(func(tx *store.Tx, m *brokerlocal.Management) error {
		rec, ok, err := tx.Record(con)
		if err != nil {
			return err
		}
		if !ok {
			return refuse(brokerlocal.CodeInvalidObject, "unknown connection")
		}
		if _, had := m.Locks[con]; !had && len(m.Locks) >= brokerlocal.MaxLocks {
			return refuse(brokerlocal.CodeInvalidObject, "too many locked connections")
		}
		max := rec.Ceiling
		for _, f := range []struct {
			set  string
			dst  *string
			want string
		}{{opts.Access, &max.Access, "read"}, {opts.Raw, &max.Raw, "deny"}, {opts.MCP, &max.MCP, "deny"}} {
			switch f.set {
			case "":
			case f.want:
				*f.dst = f.want
			default:
				return refuse(brokerlocal.CodeInvalidObject, "a lock lowers access to read, raw and mcp to deny")
			}
		}
		if err := brokerlocal.ValidateCeiling(max); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "lock")
		}
		lock = brokerlocal.Lock{Max: max, Full: opts.Full}
		if had, ok := m.Locks[con]; ok && s.st.Managed() { // a pool's locks end only when they are cleared
			if lock, err = joinLocks(had, lock); err != nil {
				return err
			}
		}
		m.Locks[con] = lock
		if err := s.noCopies(tx, con); err != nil {
			return err
		}
		if err := s.lockAccount(tx, rec, lock); err != nil {
			return err
		}
		if ok, _ := brokerlocal.WithinLock(lock, rec.Ceiling); !ok {
			next := rec
			next.Ceiling = lock.Max
			if err := tx.PutRecord(next); err != nil {
				return refuse(brokerlocal.CodeInvalidObject, "record")
			}
			narrowed, revision = &next, tx.RecordRevision()
			return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindConnection,
				ID: con, PrevDigest: recordDigest(rec), NewDigest: recordDigest(next), Outcome: brokerlocal.OutcomeAppliedLocally})
		}
		return nil
	})
	if err == nil && narrowed != nil {
		// Every write of a record has an outcome: the gateway tells by the first one where the store started (06).
		s.queueLocal(KindNarrow, *narrowed, revision, "", "")
	}
	return lock, changed, err
}

// ClearLock removes connection con's lock as the local operator. Clearing a connection that isn't locked changes
// nothing. In a pool the locks of the account's other connections stay, also of deleted ones (ClearAccountLock). It
// reports whether the locks changed.
func (s *State) ClearLock(con string) (bool, error) {
	account := false
	changed, err := s.changeManagement(func(tx *store.Tx, m *brokerlocal.Management) error {
		_, shown := m.Locks[con]
		delete(m.Locks, con)
		rec, ok, err := tx.Record(con)
		switch {
		case err != nil:
			return err
		case !ok:
			return s.lockOutlives(tx, con)
		}
		if account, err = s.unlockAccount(tx, rec); err != nil || !account || shown {
			return err
		}
		// Only the account had it, after a reset of the management, whose change would be the log's entry.
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindConnection, ID: con,
			Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	return changed || (account && err == nil), err
}

// changeManagement applies fn to the stored management object as the local operator and logs a change (kind
// "settings", id "management", the digests of the old and new objects). It reports whether the object changed. An
// unreadable object is refused with the reset hint.
func (s *State) changeManagement(fn func(tx *store.Tx, m *brokerlocal.Management) error) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.manage(fn)
}

// manage is changeManagement for a caller that holds s.mu.
func (s *State) manage(fn func(tx *store.Tx, m *brokerlocal.Management) error) (bool, error) {
	changed := false
	err := s.update(func(tx *store.Tx) error {
		prev, err := managementIn(tx)
		if err != nil {
			return err
		}
		next := prev
		next.Locks = maps.Clone(prev.Locks)
		if err := fn(tx, &next); err != nil {
			return err
		}
		pd, err := brokerlocal.ManagementDigest(prev)
		if err != nil {
			return err
		}
		nd, err := brokerlocal.ManagementDigest(next)
		if err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "management")
		}
		if string(pd) == string(nd) {
			return nil
		}
		b, err := brokerlocal.MarshalManagement(next)
		if err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "management")
		}
		if err := tx.PutMeta(metaManagement, b); err != nil {
			return err
		}
		changed = true
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindSettings,
			ID: brokerlocal.ManagementID, PrevDigest: pd, NewDigest: nd, Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	return changed, err
}

// unlockDeleted drops a deleted connection's lock inside the delete's transaction; nothing is logged beyond the
// delete itself. An unreadable object is left as it is (the reset clears it), so a delete still works.
func unlockDeleted(tx *store.Tx, con string) error {
	m, err := managementIn(tx)
	if err != nil {
		return nil //nolint:nilerr // the reset handles an unreadable object; deleting the connection mustn't wait for it
	}
	if _, ok := m.Locks[con]; !ok {
		return nil
	}
	delete(m.Locks, con)
	b, err := brokerlocal.MarshalManagement(m)
	if err != nil {
		return err
	}
	return tx.PutMeta(metaManagement, b)
}

// RemoteCredentialAllowed decides a credential change over the tunnel (a sealed put or rotate, or an OAuth flow the
// gateway begins) on slot of connection con (27 Modes, Locks; ADR-0039): refused (ceiling_locked) under a full lock;
// in local mode refused (mode_local) unless the connection already pins an account and the slot's credential is
// probed against that pin, so a re-authorisation can only be the same account. The OAuth app's slot and a
// socket-mode stream's own slot name no account: a local broker keeps them for the host.
func (s *State) RemoteCredentialAllowed(con, slot string) error {
	var code, reason string
	err := s.st.View(func(tx *store.Tx) error {
		rec, _, err := tx.Record(con)
		if err != nil {
			return err
		}
		code, reason = s.tunnelManagement(tx).RemoteCredential(con, rec.Account, s.pinChecked(rec, slot))
		return nil
	})
	if err != nil {
		return err
	}
	if code != "" {
		return refuse(code, reason)
	}
	return nil
}

// pinChecked reports whether a credential in slot of rec is probed against the account pin (credentials.go commit,
// manifest.PinChecked).
func (s *State) pinChecked(rec brokerlocal.ConnectionRecord, slot string) bool {
	m, ok := s.ms.Get(rec.Connector, rec.Major)
	return ok && manifest.PinChecked(m.Manifest, slot)
}

// withinLock refuses (ceiling_locked) a ceiling above connection con's lock, for a tunnel change.
func (s *State) withinLock(tx *store.Tx, con string, c brokerlocal.Ceiling) error {
	l, ok := s.tunnelManagement(tx).Lock(con)
	if !ok {
		return nil
	}
	if ok, why := brokerlocal.WithinLock(l, c); !ok {
		return refuse(brokerlocal.CodeCeilingLocked, why)
	}
	return nil
}

// managementReport returns what StateReport carries: the mode and the locks. An unreadable object reports local.
func (s *State) managementReport() (string, brokerlocal.Management) {
	var m brokerlocal.Management
	_ = s.st.View(func(tx *store.Tx) error {
		m = s.tunnelManagement(tx)
		return nil
	})
	return m.Mode, m
}
