package state

import (
	"bytes"
	"context"
	"encoding/hex"
	"maps"
	"slices"
	"strings"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// This file applies the limits that belong to an account, in a broker pool (37 The account keeps its limit). Destroying a
// connection doesn't free its account from them, so the account can be connected again, but never with more access.

// accountKeys returns the names of the limit of rec's account: those of its stable id, if the account rec is pinned to is
// known to have one.
func (s *State) accountKeys(tx *store.Tx, rec brokerlocal.ConnectionRecord) (store.AccountKeys, error) {
	instance, err := s.accountInstance(rec)
	if err != nil {
		return store.AccountKeys{}, err
	}
	return s.accountNames(context.Background(), rec.Connector, instance, tx.StableAccount(rec.Connector, instance, rec.Account))
}

// accountNames returns the names of an account by one of its ids. It may ask the key backend, once per id.
func (s *State) accountNames(ctx context.Context, connector, instance, account string) (store.AccountKeys, error) {
	k, err := s.limits.Account(ctx, s.workspace, connector, instance, account)
	if err != nil {
		return store.AccountKeys{}, refuse(grant.RefusalStoreUnavailable, "account limits")
	}
	return k, nil
}

// limited returns c within limit, and whether that is less than c. A ceiling already within it stays as it is written.
func limited(c, limit brokerlocal.Ceiling) (brokerlocal.Ceiling, bool, error) {
	if within, _ := brokerlocal.CeilingNarrowing(limit, c); within {
		return c, false, nil
	}
	out, err := brokerlocal.ClipCeiling(c, limit)
	return out, true, err
}

// effective returns rec as it may be used: with its ceiling within the limits of its account. Every execution asks for the
// record anew, so a new limit binds a connection that already works. The result is never stored or reported as the
// record. A disabled record is returned as it is: nothing runs on it, and destroying its credential mustn't depend on
// the limits being readable.
func (s *State) effective(tx *store.Tx, rec brokerlocal.ConnectionRecord) (brokerlocal.ConnectionRecord, error) {
	if !s.st.Managed() || rec.Account == "" || rec.Status != brokerlocal.StatusActive {
		return rec, nil
	}
	k, err := s.accountKeys(tx, rec)
	if err != nil {
		return rec, err
	}
	var limits []brokerlocal.Ceiling
	if l, ok, err := tx.Limit(k); err != nil {
		return rec, err
	} else if ok {
		limits = append(limits, l.Ceiling)
	}
	// The host's own limits are for the whole pool, where another workspace may know only one of the ids.
	instance, err := s.accountInstance(rec)
	if err != nil {
		return rec, err
	}
	for _, id := range tx.AccountIDs(rec.Connector, instance, rec.Account) {
		if k, err = s.accountNames(context.Background(), rec.Connector, instance, id); err != nil {
			return rec, err
		}
		if c, ok, err := s.limits.Host(k); err != nil {
			return rec, err
		} else if ok {
			limits = append(limits, c)
		}
	}
	for _, l := range limits {
		c, _, err := limited(rec.Ceiling, l)
		if err != nil { // no root principal in common, which no ceiling can say
			rec.Status = brokerlocal.StatusDisabled
			return rec, nil //nolint:nilerr // the record allows nothing
		}
		rec.Ceiling = c
	}
	return rec, nil
}

// inUse reports whether a connection holds a credential of its account. The OAuth app's slot names none.
func inUse(tx *store.Tx, con string) bool {
	for _, c := range tx.Credentials(con) {
		if !brokerlocal.IsAppSlot(c.Slot) {
			return true
		}
	}
	return false
}

// withoutOwner returns a ceiling of rec without the binding to its owner, for the account's limit or lock. A personal
// connection is bound to its owner whatever its ceiling says (ceiling.Check). In the account's limit the binding would
// keep everybody else in the workspace out of the account, also after the owner disconnected it.
func withoutOwner(rec brokerlocal.ConnectionRecord, c brokerlocal.Ceiling) brokerlocal.Ceiling {
	if boundToOwner(rec, c) {
		c.RootPrincipals = nil
	}
	return c
}

func boundToOwner(rec brokerlocal.ConnectionRecord, c brokerlocal.Ceiling) bool {
	return rec.Scope == brokerlocal.ScopePersonal && len(c.RootPrincipals) == 1 && c.RootPrincipals[0] == rec.Owner
}

// joinLocks returns the lock that promises what both do.
func joinLocks(a, b brokerlocal.Lock) (brokerlocal.Lock, error) {
	max, _, err := limited(a.Max, b.Max)
	if err != nil {
		return a, refuse(brokerlocal.CodeCeilingLocked, "the locks on the account have no root principal in common")
	}
	return brokerlocal.Lock{Max: max, Full: a.Full || b.Full}, nil
}

// accountLock returns what all locks of an account say together, or nil without one.
func accountLock(l store.AccountLimit) (*brokerlocal.Lock, error) {
	var all *brokerlocal.Lock
	for _, id := range slices.Sorted(maps.Keys(l.Locks)) {
		lock := l.Locks[id]
		if all != nil {
			var err error
			if lock, err = joinLocks(*all, lock); err != nil {
				return nil, err
			}
		}
		all = &lock
	}
	return all, nil
}

// addLock adds lock to what the account is locked to by rec, and never takes anything away.
func addLock(l *store.AccountLimit, rec brokerlocal.ConnectionRecord, lock brokerlocal.Lock) error {
	lock.Max = withoutOwner(rec, lock.Max)
	if had, ok := l.Locks[rec.ID]; ok {
		var err error
		if lock, err = joinLocks(had, lock); err != nil {
			return err
		}
	} else if len(l.Locks) >= brokerlocal.MaxLocks {
		return refuse(brokerlocal.CodeInvalidObject, "too many locks on the account")
	}
	if l.Locks == nil {
		l.Locks = map[string]brokerlocal.Lock{}
	}
	l.Locks[rec.ID] = lock
	_, err := accountLock(*l)
	return err
}

// activate puts a connection under its account's limit, in the transaction that stores its credential: the record gets a
// ceiling within it and the account's lock, and the limit follows a narrower record. It returns the record to store.
func (s *State) activate(tx *store.Tx, rec brokerlocal.ConnectionRecord, source string, k store.AccountKeys) (brokerlocal.ConnectionRecord, error) {
	lim, ok, err := tx.Limit(k)
	if err != nil {
		return rec, err
	}
	const others = "the broker host limited the account to other people"
	mine := withoutOwner(rec, rec.Ceiling)
	if !ok {
		lim.Ceiling = mine
	} else {
		if rec.Ceiling, _, err = limited(rec.Ceiling, lim.Ceiling); err != nil {
			return rec, refuse(brokerlocal.CodeCeilingLocked, others)
		}
		if lim.Ceiling, _, err = limited(lim.Ceiling, mine); err != nil {
			return rec, refuse(brokerlocal.CodeCeilingLocked, others)
		}
	}
	m, err := managementIn(tx)
	if err != nil {
		return rec, err
	}
	present, err := accountLock(lim)
	if err != nil {
		return rec, err
	}
	if present != nil && present.Full && source == SourceTunnel {
		return rec, refuse(brokerlocal.CodeCeilingLocked, "the account is locked on the broker host: its credential is set there")
	}
	own, locked := m.Lock(rec.ID)
	if locked {
		if err := addLock(&lim, rec, own); err != nil {
			return rec, err
		}
	}
	if present != nil {
		copied := *present
		if locked {
			if copied, err = joinLocks(own, *present); err != nil {
				return rec, err
			}
		}
		if err := addLock(&lim, rec, copied); err != nil {
			return rec, err
		}
		if !locked && !slices.Contains(lim.Copies, rec.ID) {
			lim.Copies = append(lim.Copies, rec.ID)
		}
		m.Locks[rec.ID] = copied
		b, err := brokerlocal.MarshalManagement(m)
		if err != nil {
			return rec, refuse(brokerlocal.CodeInvalidObject, "management")
		}
		if err := tx.PutMeta(metaManagement, b); err != nil {
			return rec, err
		}
	}
	return rec, tx.PutLimit(k, lim)
}

// knowAccount takes in what an answer of the service said about rec's account, in the transaction that stores rec: its pin
// is the stable id, and earlier is another id of the same account. From then on the account has one limit, which both ids
// name (accountKeys), so what either had is joined first: a limit or lock holds for every connection of the account at
// once, and ends for all of them too.
//
// Without proof the earlier id can have been another account's before (Account.ActsAsFixed). Then the two stay two accounts, and
// rec's takes over what limits the earlier id, once: when its pin gets the stable form.
func (s *State) knowAccount(tx *store.Tx, rec brokerlocal.ConnectionRecord, earlier string, proof bool) error {
	if earlier == "" {
		return tx.SetPinShown(rec.ID)
	}
	if !proof && tx.PinIsStable(rec.ID) {
		return nil
	}
	instance, err := s.accountInstance(rec)
	if err != nil {
		return err
	}
	// Ids are the service's to choose. One that is an account's stable id can't be another's earlier one too, or the two
	// would become one account, and who is pinned to the first one's earlier id would lose its limit.
	if earlier != rec.Account && (tx.IsStableID(rec.Connector, instance, earlier) ||
		tx.StableAccount(rec.Connector, instance, rec.Account) != rec.Account) {
		return refuse(brokerlocal.CodeAccountMismatch, "the account's id is known as another account's")
	}
	if err := tx.SetPinStable(rec.ID); err != nil {
		return err
	}
	if earlier == rec.Account || tx.StableAccount(rec.Connector, instance, earlier) != earlier {
		return nil // nothing new, or it is known as another account's
	}
	if s.st.Managed() {
		keep := !proof && len(tx.AccountHoldersAt(rec.Connector, instance, earlier)) > 0
		if err := s.joinLimits(tx, rec, instance, earlier, keep); err != nil {
			return err
		}
	}
	if !proof {
		return nil
	}
	return tx.SetEarlierAccount(rec.Connector, instance, earlier, rec.Account)
}

// joinLimits makes one limit of those under the earlier id of rec's account and under the one it is pinned to. Both hold.
// keep leaves the earlier id its own too, for the connections that are pinned to it.
func (s *State) joinLimits(tx *store.Tx, rec brokerlocal.ConnectionRecord, instance, earlier string, keep bool) error {
	from, err := s.accountNames(context.Background(), rec.Connector, instance, earlier)
	if err != nil {
		return err
	}
	to, err := s.accountNames(context.Background(), rec.Connector, instance, rec.Account)
	if err != nil {
		return err
	}
	const nobody = "the limits of the account's earlier id and of its new one have no root principal in common"
	// The host's limit is in a file of its own, so it goes first: if this transaction fails, a limit is there too early,
	// never too late. The earlier id keeps its own, for the pool's other workspaces.
	if err := s.limits.CarryHost(from, to, func(a, b brokerlocal.Ceiling) (brokerlocal.Ceiling, error) {
		c, _, err := limited(a, b)
		if err != nil {
			return c, refuse(brokerlocal.CodeCeilingLocked, nobody)
		}
		return c, nil
	}); err != nil {
		return err
	}
	old, ok, err := tx.Limit(from)
	if err != nil || !ok {
		return err
	}
	lim, ok, err := tx.Limit(to)
	if err != nil {
		return err
	}
	if !ok {
		lim.Ceiling = old.Ceiling
	} else if lim.Ceiling, _, err = limited(lim.Ceiling, old.Ceiling); err != nil {
		return refuse(brokerlocal.CodeCeilingLocked, nobody)
	}
	for _, con := range slices.Sorted(maps.Keys(old.Locks)) {
		_, had := lim.Locks[con]
		// Its ceilings are free of an owner's binding already, so the record is only the name here.
		if err := addLock(&lim, brokerlocal.ConnectionRecord{ID: con}, old.Locks[con]); err != nil {
			return err
		}
		// A copy may go without the host's order, so one is left only where neither lock was the host's.
		switch copied := slices.Contains(old.Copies, con); {
		case !copied:
			lim.Copies = without(lim.Copies, con)
		case !had:
			lim.Copies = append(lim.Copies, con)
		}
	}
	if err := tx.PutLimit(to, lim); err != nil || keep {
		return err
	}
	return tx.DeleteLimit(from)
}

// hostChangedCeiling makes the account's limit follow the host's own change of a connection's ceiling, which is the only
// way it widens. Only what the host named follows: the record can say more than the account may do, since a limit can
// have been narrowed through another connection. A lock of the account holds here too, as one of the connection does.
func (s *State) hostChangedCeiling(tx *store.Tx, rec brokerlocal.ConnectionRecord, e LocalEdit) error {
	return s.changeLimit(tx, rec, func(l *store.AccountLimit) error {
		if e.Ceiling == nil {
			if e.FileHosts != nil {
				l.Ceiling.FileHosts = rec.Ceiling.FileHosts
			}
			if e.AllowChanges {
				files, size := l.Ceiling.Files, l.Ceiling.MaxFileBytes
				if err := allowChanges(tx, &l.Ceiling); err != nil {
					return err
				}
				if !brokerlocal.FilesAllowUpload(rec.Ceiling) { // it got no uploads, so the account's others get none by it
					l.Ceiling.Files, l.Ceiling.MaxFileBytes = files, size
				} else if now := l.Ceiling.MaxFileBytes; size != nil && (now == nil || *size < *now) {
					// Files were off, and a smaller size there may be the host's own. A larger one may be the gateway's: a limit
					// starts as a connection's ceiling.
					l.Ceiling.MaxFileBytes = size
				}
			}
		} else {
			people := l.Ceiling.RootPrincipals
			l.Ceiling = rec.Ceiling
			if boundToOwner(rec, rec.Ceiling) { // it says nothing about the people the host chose for the account
				l.Ceiling.RootPrincipals = people
			}
		}
		lock, err := accountLock(*l)
		if err != nil {
			return err
		}
		if lock != nil {
			if ok, why := brokerlocal.WithinLock(*lock, l.Ceiling); !ok {
				return refuse(brokerlocal.CodeCeilingLocked, why+": the account is locked, by this connection or another one of the account: "+
					"kelso-broker lock clear "+rec.ID+" --account first")
			}
		}
		return nil
	})
}

// ceilingNarrowed narrows the account's limit with a connection the gateway narrowed.
func (s *State) ceilingNarrowed(tx *store.Tx, rec brokerlocal.ConnectionRecord) error {
	return s.changeLimit(tx, rec, func(l *store.AccountLimit) (err error) {
		if l.Ceiling, _, err = limited(l.Ceiling, withoutOwner(rec, rec.Ceiling)); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "no root principal in common with the account's limit")
		}
		return nil
	})
}

// lockAccount locks rec's account with a lock the host set on rec, whether or not rec has a credential.
func (s *State) lockAccount(tx *store.Tx, rec brokerlocal.ConnectionRecord, lock brokerlocal.Lock) error {
	if !s.st.Managed() || rec.Account == "" {
		return nil
	}
	k, err := s.accountKeys(tx, rec)
	if err != nil {
		return err
	}
	lim, ok, err := tx.Limit(k)
	if err != nil {
		return err
	}
	if !ok {
		lim.Ceiling = withoutOwner(rec, rec.Ceiling)
	}
	if err := addLock(&lim, rec, lock); err != nil {
		return err
	}
	if lim.Ceiling, _, err = limited(lim.Ceiling, lim.Locks[rec.ID].Max); err != nil {
		return refuse(brokerlocal.CodeCeilingLocked, "no root principal in common with the account's limit")
	}
	return tx.PutLimit(k, lim)
}

// unlockAccount takes away what rec's lock added to its account's, and reports whether there was anything.
func (s *State) unlockAccount(tx *store.Tx, rec brokerlocal.ConnectionRecord) (bool, error) {
	if !s.st.Managed() || rec.Account == "" {
		return false, nil
	}
	k, err := s.accountKeys(tx, rec)
	if err != nil {
		return false, err
	}
	lim, _, err := tx.Limit(k)
	if err != nil {
		return false, err
	}
	if _, ok := lim.Locks[rec.ID]; !ok {
		return false, nil
	}
	delete(lim.Locks, rec.ID)
	lim.Copies = without(lim.Copies, rec.ID)
	return true, tx.PutLimit(k, lim)
}

func without(ids []string, id string) []string {
	return slices.DeleteFunc(slices.Clone(ids), func(x string) bool { return x == id })
}

// noCopies makes the copies of locks that a connection has count as set by the host, who now locks the connection itself.
// It may have left their accounts: dropping one there would end the host's own lock on the connection too. So the lock is
// refused while a copy may exist that can't be read now but can later. One in a damaged limit goes with its reset.
func (s *State) noCopies(tx *store.Tx, con string) error {
	if !s.st.Managed() {
		return nil
	}
	set := map[string]store.AccountLimit{}
	if err := tx.EachLimit(s.limits, func(name []byte, lim store.AccountLimit, err error) error {
		damaged, all := LimitDamaged(err)
		switch {
		case all:
			return &ChangeError{Code: brokerlocal.CodeInvalidObject, Reason: "the limits file doesn't belong to this store, so a lock " +
				"set now could end later without your order. To stop the connection at once and lose nothing: kelso-broker " +
				"connection set " + con + " --status disabled. To lock it, put the right file back, or replace all limits " +
				"with kelso-broker limit reset --all, then lock again", Err: err}
		case err != nil && !damaged:
			return err
		case slices.Contains(lim.Copies, con):
			lim.Copies = without(lim.Copies, con)
			set[string(name)] = lim
		}
		return nil
	}); err != nil {
		return err
	}
	return putLimits(tx, set)
}

func putLimits(tx *store.Tx, all map[string]store.AccountLimit) error {
	for name, lim := range all {
		if err := tx.PutLimitNamed([]byte(name), lim); err != nil {
			return err
		}
	}
	return nil
}

// dropCopies removes the copies of an account's lock that a connection leaves when its last credential is destroyed or it
// is deleted. Otherwise every sign-in to a locked account would leave one more, until no lock fits any more. One without
// which the account would be locked less stays: only the host ends a lock. It needs no key backend, which a destruction
// mustn't wait for.
func (s *State) dropCopies(tx *store.Tx, con string) error {
	if !s.st.Managed() || inUse(tx, con) {
		return nil
	}
	m, err := managementIn(tx)
	if err != nil {
		return nil //nolint:nilerr // the copy stays, which locks no less
	}
	if _, shown := m.Locks[con]; !shown {
		return nil
	}
	drop, left := map[string]store.AccountLimit{}, false
	if err := tx.EachLimit(s.limits, func(name []byte, lim store.AccountLimit, err error) error {
		if _, set := lim.Locks[con]; err != nil || !set {
			return nil //nolint:nilerr // what can't be read stays as it is
		}
		if rest, ok := withoutCopy(lim, con); ok {
			drop[string(name)] = rest
		} else {
			left = true
		}
		return nil
	}); err != nil {
		return err
	}
	if err := putLimits(tx, drop); err != nil {
		return err
	}
	if len(drop) == 0 || left {
		return nil
	}
	// The connection's own lock was the copy. Kept, it would count as set by the host at the next sign-in.
	return unlockDeleted(tx, con)
}

// withoutCopy returns lim without the copy that con has, if there is one and the others lock the account as much.
func withoutCopy(lim store.AccountLimit, con string) (store.AccountLimit, bool) {
	if !slices.Contains(lim.Copies, con) {
		return lim, false
	}
	all, err := accountLock(lim)
	if err != nil {
		return lim, false
	}
	lim.Locks, lim.Copies = maps.Clone(lim.Locks), without(lim.Copies, con)
	delete(lim.Locks, con)
	rest, err := accountLock(lim)
	if err != nil || rest == nil || rest.Full != all.Full {
		return lim, false
	}
	_, wider, err := limited(rest.Max, all.Max)
	return lim, err == nil && !wider
}

// AccountLock is what the host locked an account to.
type AccountLock struct {
	ID          string           // names the account for ClearAccountLock. It changes when the limit gets a new key
	Lock        brokerlocal.Lock // all locks together
	Connections []string         // those of the account that it was set on
	Gone        []string         // those it was set on that were deleted, or moved to another account
	Unknown     []string         // those it was set on that are one or the other: Err says why
	Err         error            // Lock is empty too when the limit itself can't be read
}

// accountIDPrefix marks the id of an account among connection ids.
const accountIDPrefix = "lim_"

// IsAccountID reports whether id has the form of AccountLock's ID.
func IsAccountID(id string) bool { return strings.HasPrefix(id, accountIDPrefix) }

// accountID shortens an account's name in the store, which is a keyed hash and doesn't tell the account.
func accountID(name []byte) string {
	return accountIDPrefix + hex.EncodeToString(name[:min(len(name), 10)])
}

// AccountLocks lists the locked accounts of a pool's store, and those whose limit can't be read. The store doesn't know
// an account's name at the service, only that of its connections.
func (s *State) AccountLocks() ([]AccountLock, error) {
	if !s.st.Managed() {
		return nil, nil
	}
	var out []AccountLock
	err := s.st.View(func(tx *store.Tx) error {
		return tx.EachLimit(s.limits, func(name []byte, lim store.AccountLimit, err error) error {
			switch {
			case err != nil:
				out = append(out, AccountLock{ID: accountID(name), Err: err})
			case len(lim.Locks) > 0:
				out = append(out, s.describeLock(tx, name, lim))
			}
			return nil
		})
	})
	return out, err
}

// LocksLeftBy returns the ids of the accounts that a connection locked and that aren't its account now. unread is the
// number of limits that can't be read: they don't tell who locked them.
func (s *State) LocksLeftBy(con string) (ids []string, unread int, err error) {
	if !s.st.Managed() {
		return nil, 0, nil
	}
	err = s.st.View(func(tx *store.Tx) error {
		return tx.EachLimit(s.limits, func(name []byte, lim store.AccountLimit, err error) error {
			if err != nil {
				unread++
				return nil
			}
			if _, set := lim.Locks[con]; !set {
				return nil
			}
			here, err := s.pinnedTo(tx, con, name)
			if err == nil && !here {
				ids = append(ids, accountID(name))
			}
			return err
		})
	})
	return ids, unread, err
}

// AccountLockOf returns the lock of a connection's account, wherever it was set. It has no ID: the limit can still be
// stored under an older key's name.
func (s *State) AccountLockOf(con string) (l AccountLock, ok bool, err error) {
	if !s.st.Managed() {
		return l, false, nil
	}
	err = s.st.View(func(tx *store.Tx) error {
		rec, has, err := tx.Record(con)
		if err != nil || !has || rec.Account == "" {
			return err
		}
		k, err := s.accountKeys(tx, rec)
		if err != nil {
			return err
		}
		lim, _, err := tx.Limit(k)
		if err != nil || len(lim.Locks) == 0 {
			return err
		}
		ok = true
		l = s.describeLock(tx, k.Workspace[0], lim)
		l.ID = ""
		return l.Err
	})
	return l, ok, err
}

func (s *State) describeLock(tx *store.Tx, name []byte, lim store.AccountLimit) AccountLock {
	out := AccountLock{ID: accountID(name)}
	all, err := accountLock(lim)
	if err != nil {
		out.Err = err
	} else {
		out.Lock = *all
	}
	for _, id := range slices.Sorted(maps.Keys(lim.Locks)) {
		switch here, err := s.pinnedTo(tx, id, name); {
		case err != nil:
			out.Err, out.Unknown = err, append(out.Unknown, id)
		case here:
			out.Connections = append(out.Connections, id)
		default:
			out.Gone = append(out.Gone, id)
		}
	}
	return out
}

// pinnedTo reports whether connection con exists and is pinned to the account with this name in the store.
func (s *State) pinnedTo(tx *store.Tx, con string, name []byte) (bool, error) {
	rec, ok, err := tx.Record(con)
	if err != nil || !ok || rec.Account == "" {
		return false, err
	}
	k, err := s.accountKeys(tx, rec)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(k.Workspace, func(n []byte) bool { return bytes.Equal(n, name) }), nil
}

// ClearAccountLock ends the whole lock of one account as the local operator: what every connection added to it, deleted
// ones included. of is an AccountLock's ID or a connection. A connection stands for the account it has now, whatever it
// locked before; without one, because it was deleted for example, for the account it locked, if that is only one. It
// reports whether there was a lock.
func (s *State) ClearAccountLock(of string) (bool, error) {
	if !s.st.Managed() {
		return false, refuse(brokerlocal.CodeInvalidObject, "accounts have locks of their own only in a broker pool")
	}
	cleared := false
	_, err := s.changeManagement(func(tx *store.Tx, m *brokerlocal.Management) error {
		name, lim, err := s.lockedAccount(tx, of)
		if err != nil || name == nil {
			return err
		}
		set := slices.Sorted(maps.Keys(lim.Locks))
		for _, id := range set {
			here, err := s.pinnedTo(tx, id, name)
			if err != nil {
				return err
			}
			if here {
				delete(m.Locks, id)
			}
		}
		lim.Locks, lim.Copies = nil, nil
		if err := tx.PutLimitNamed(name, lim); err != nil {
			return err
		}
		cleared = true
		con := of
		if IsAccountID(of) {
			con = set[0]
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindConnection, ID: con,
			Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	return cleared && err == nil, err
}

// lockedAccount finds the one account ClearAccountLock is asked for. name is nil when that isn't locked.
func (s *State) lockedAccount(tx *store.Tx, of string) (name []byte, lim store.AccountLimit, err error) {
	is := func(_ []byte, l store.AccountLimit) bool { _, set := l.Locks[of]; return set }
	if IsAccountID(of) {
		is = func(n []byte, _ store.AccountLimit) bool { return accountID(n) == of }
	} else if rec, ok, err := tx.Record(of); err != nil {
		return nil, lim, err
	} else if !ok && !tx.IDUsed(of) {
		return nil, lim, refuse(brokerlocal.CodeInvalidObject, "unknown connection")
	} else if ok && rec.Account != "" {
		k, err := s.accountKeys(tx, rec)
		if err != nil {
			return nil, lim, err
		}
		if _, _, err := tx.Limit(k); err != nil { // or a damaged one would pass for one without a lock
			return nil, lim, err
		}
		is = func(n []byte, _ store.AccountLimit) bool {
			return slices.ContainsFunc(k.Workspace, func(own []byte) bool { return bytes.Equal(own, n) })
		}
	}
	var ids []string
	err = tx.EachLimit(s.limits, func(n []byte, l store.AccountLimit, err error) error {
		if err != nil { // it allows nothing, and mustn't keep another account locked
			if IsAccountID(of) && is(n, l) {
				return err
			}
			return nil
		}
		if len(l.Locks) > 0 && is(n, l) {
			name, lim, ids = n, l, append(ids, accountID(n))
		}
		return nil
	})
	switch {
	case err != nil:
		return nil, lim, err
	case len(ids) > 1:
		return nil, lim, refuse(brokerlocal.CodeInvalidObject, of+" stands for more than one locked account. "+
			"kelso-broker lock clear <id> --account ends the locks of one, by its id or a connection that has it now: "+strings.Join(ids, ", "))
	case len(ids) == 0 && IsAccountID(of):
		return nil, lim, refuse(brokerlocal.CodeInvalidObject, "no locked account "+of+": kelso-broker manage show lists them")
	}
	return name, lim, nil
}

// lockOutlives refuses to clear the lock of a deleted connection by its id alone: it belongs to the account.
func (s *State) lockOutlives(tx *store.Tx, con string) error {
	if !s.st.Managed() {
		return nil
	}
	if !tx.IDUsed(con) {
		return refuse(brokerlocal.CodeInvalidObject, "unknown connection")
	}
	return tx.EachLimit(s.limits, func(_ []byte, lim store.AccountLimit, err error) error {
		if _, ok := lim.Locks[con]; err == nil && ok {
			return refuse(brokerlocal.CodeCeilingLocked, "the connection was deleted, and its lock stays with the account: "+
				"kelso-broker lock clear "+con+" --account ends all locks of that account")
		}
		return nil
	})
}

// changeLimit changes the limit of rec's account in this workspace. A connection that lost the account to another one has
// no say.
func (s *State) changeLimit(tx *store.Tx, rec brokerlocal.ConnectionRecord, change func(l *store.AccountLimit) error) error {
	if !s.st.Managed() || rec.Account == "" {
		return nil
	}
	k, err := s.accountKeys(tx, rec)
	if err != nil {
		return err
	}
	instance, err := s.accountInstance(rec)
	if err != nil {
		return err
	}
	if !inUse(tx, rec.ID) {
		for _, id := range tx.AccountIDs(rec.Connector, instance, rec.Account) {
			for _, h := range tx.AccountHoldersAt(rec.Connector, instance, id) {
				if h != rec.ID && inUse(tx, h) {
					return nil
				}
			}
		}
	}
	lim, ok, err := tx.Limit(k)
	if err != nil {
		return err
	}
	if !ok {
		lim.Ceiling = withoutOwner(rec, rec.Ceiling)
	}
	if err := change(&lim); err != nil {
		return err
	}
	return tx.PutLimit(k, lim)
}
