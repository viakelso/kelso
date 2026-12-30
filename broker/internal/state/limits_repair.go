package state

import (
	"context"
	"errors"
	"maps"
	"slices"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// LimitReset is what a reset of account limits left.
type LimitReset struct {
	Connections []string // the accounts' limits are now what these and their own locks allow
	Accounts    int      // that have a limit again
	Lost        []string // connections whose locks nothing holds any more, as far as the old limits could be read
}

// ResetAccountLimit replaces the limit of one account that can't be read, as the local operator. id is AccountLock's. The
// new limit is what the account's connections and their own locks allow together. Without a connection the account has no
// limit until somebody signs in. What only the old limit knew is lost, so a readable one is refused.
func (s *State) ResetAccountLimit(id string) (LimitReset, error) {
	return s.resetLimits(func(tx *store.Tx) ([]store.AccountLimit, func([][]byte) bool, error) {
		if own, err := tx.BelongsTo(s.limits); err != nil {
			return nil, nil, err
		} else if !own {
			return nil, nil, refuse(brokerlocal.CodeInvalidObject, "the limits file doesn't belong to this store, so no limit can be read: "+
				"put the right one back, or replace all with kelso-broker limit reset --all")
		}
		var damaged [][]byte
		readable := false
		if err := tx.EachLimit(s.limits, func(name []byte, _ store.AccountLimit, err error) error {
			switch {
			case accountID(name) != id:
			case err != nil:
				damaged = append(damaged, name)
			default:
				readable = true
			}
			return nil
		}); err != nil {
			return nil, nil, err
		}
		switch {
		case readable:
			return nil, nil, refuse(brokerlocal.CodeInvalidObject, "the limit of "+id+" can be read: change it by ceiling apply on a "+
				"connection of the account, and end its locks by kelso-broker lock clear "+id+" --account")
		case len(damaged) != 1:
			return nil, nil, refuse(brokerlocal.CodeInvalidObject, "no account "+id+" with a limit that can't be read: kelso-broker manage show lists them")
		}
		is := func(names [][]byte) bool {
			return slices.ContainsFunc(names, func(n []byte) bool { return string(n) == string(damaged[0]) })
		}
		return nil, is, tx.DeleteLimitNamed(damaged[0])
	})
}

// ResetAllLimits ties the store to another limits file than the one its limits were written with, as the local operator:
// for when that file is lost. Every account that a connection has gets a limit as ResetAccountLimit makes it; the others
// have none until somebody signs in. While the file fits, it is refused.
func (s *State) ResetAllLimits() (LimitReset, error) {
	return s.resetLimits(func(tx *store.Tx) ([]store.AccountLimit, func([][]byte) bool, error) {
		if own, err := tx.BelongsTo(s.limits); err != nil {
			return nil, nil, err
		} else if own {
			return nil, nil, refuse(brokerlocal.CodeInvalidObject, "the limits file belongs to this store: reset a single account that can't be read, by its id from kelso-broker manage show")
		}
		old, err := tx.DropLimits()
		return old, func([][]byte) bool { return true }, err
	})
}

// resetLimits lets drop remove limits, and makes new ones for the accounts whose names drop's function takes.
func (s *State) resetLimits(drop func(*store.Tx) ([]store.AccountLimit, func(names [][]byte) bool, error)) (LimitReset, error) {
	var out LimitReset
	if !s.st.Managed() {
		return out, refuse(brokerlocal.CodeInvalidObject, "accounts have limits of their own only in a broker pool")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.update(func(tx *store.Tx) error {
		m, err := managementIn(tx) // unreadable: its locks would be left out
		if err != nil {
			return err
		}
		old, is, err := drop(tx)
		if err != nil {
			return err
		}
		recs, err := tx.Records()
		if err != nil {
			return err
		}
		kept, accounts := map[string]bool{}, map[string]bool{}
		for _, rec := range recs {
			if rec.Account == "" {
				continue
			}
			k, err := s.accountKeys(context.Background(), rec)
			if err != nil {
				return err
			}
			if !is(k.Workspace) {
				continue
			}
			if err := s.limitFrom(tx, k, rec, m); err != nil {
				return err
			}
			out.Connections = append(out.Connections, rec.ID)
			accounts[string(k.Workspace[0])] = true
			_, kept[rec.ID] = m.Lock(rec.ID)
		}
		out.Accounts = len(accounts)
		lost := map[string]bool{}
		for _, lim := range old {
			for id := range lim.Locks {
				if !kept[id] {
					lost[id] = true
				}
			}
		}
		out.Lost = slices.Sorted(maps.Keys(lost))
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindSettings,
			ID: brokerlocal.ManagementID, Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	if err != nil {
		return LimitReset{}, err
	}
	return out, nil
}

// limitFrom adds what a connection and its own lock say to its account's new limit.
func (s *State) limitFrom(tx *store.Tx, k store.AccountKeys, rec brokerlocal.ConnectionRecord, m brokerlocal.Management) error {
	lim, ok, err := tx.Limit(k)
	if err != nil {
		return err
	}
	apart := refuse(brokerlocal.CodeInvalidObject, "the connections of an account are limited to different people, "+rec.ID+
		" among them, so they give no limit together: change the ceiling of one first")
	c := withoutOwner(rec, rec.Ceiling)
	if !ok {
		lim.Ceiling = c
	} else if lim.Ceiling, _, err = limited(lim.Ceiling, c); err != nil {
		return apart
	}
	if own, locked := m.Lock(rec.ID); locked {
		if err := addLock(&lim, rec, own); err != nil {
			return err
		}
		if lim.Ceiling, _, err = limited(lim.Ceiling, lim.Locks[rec.ID].Max); err != nil {
			return apart
		}
	}
	return tx.PutLimit(k, lim)
}

// LimitDamaged reports whether err is about a limit that stays unreadable until it is reset, not about a key backend that
// is away. all: it holds for every limit of the store.
func LimitDamaged(err error) (damaged, all bool) {
	return errors.Is(err, store.ErrCorrupt), errors.Is(err, store.ErrOtherLimits)
}
