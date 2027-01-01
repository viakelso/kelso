package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// metaHostList is the store meta key of the host's list (dCBOR host-list).
const metaHostList = "host_list"

// metaHostListNoted is the store meta key of the last change of the pool's list that the change log has (NoteHostList): its number
// (8 bytes, big-endian) and the digest of the list after it.
const metaHostListNoted = "host_list_noted"

// ErrPoolsList is returned for a list that is set in a pool's store: the pool has one for all of them.
var ErrPoolsList = errors.New("a store goes by the list of its pool: use kelso-broker pool host-list apply in the pool's folder")

// HostList returns the host's list, an empty one when none is set. A pool's store reads the pool's.
func (s *State) HostList() (brokerlocal.HostList, error) {
	if s.poolList != nil {
		l, err := s.poolList()
		if err != nil {
			return brokerlocal.HostList{}, refuse(grant.RefusalStoreUnavailable, "the pool's host list")
		}
		return l, nil
	}
	var b []byte
	if err := s.st.View(func(tx *store.Tx) error { b = tx.Meta(metaHostList); return nil }); err != nil {
		return brokerlocal.HostList{}, refuse(grant.RefusalStoreUnavailable, "")
	}
	if len(b) == 0 {
		return brokerlocal.HostList{V: brokerlocal.Version}, nil
	}
	l, err := brokerlocal.DecodeHostList(b)
	if err != nil {
		return brokerlocal.HostList{}, refuse(grant.RefusalStoreUnavailable, "stored host list")
	}
	return l, nil
}

// InstallMode says whether this broker serves other people's workspaces, as its operator set it in the host's list. A pool's
// store always does. A list that can't be read counts as hosted, with the error.
func (s *State) InstallMode() (appuse.Mode, error) {
	if s.st.Managed() {
		return appuse.Hosted, nil
	}
	l, err := s.HostList()
	if err != nil || l.Hosted {
		return appuse.Hosted, err
	}
	return appuse.Standalone, nil
}

// LostApps is a product that lost apps by a change of the list. Its consents still name it, so the apps can't sign in again on
// those connections: they are another consumer now, or nobody's.
type LostApps struct {
	Product string
	Apps    []string
	SignIns int // credentials with an active consent for the product
	// Withdrawn counts the slots where the product's consent is withdrawn. That names the product too, so it doesn't
	// stand against the apps under another one.
	Withdrawn int
}

// LostApps tells what l would take from products, with the sign-ins and withdrawals that name them, and of how many credentials that can't be
// told because they don't open.
func (s *State) LostApps(ctx context.Context, l brokerlocal.HostList) (lost []LostApps, unread int, err error) {
	have, err := s.HostList()
	if err != nil {
		return nil, 0, err
	}
	at := map[string]int{}
	for _, p := range have.Products {
		var gone []string
		// As SignInConsumer finds a product: by the managing app in a managed workspace, by the others elsewhere. A managing app of
		// no product can still sign in there, because then nobody knows for whom it is.
		if s.st.TakesOrders() {
			if next := l.ProductManagedBy(p.ManagingApp); next != "" && next != p.ID {
				gone = append(gone, p.ManagingApp)
			}
		} else {
			for _, a := range p.Apps {
				if l.ProductOf(a) != p.ID {
					gone = append(gone, a)
				}
			}
		}
		if len(gone) > 0 {
			at[p.ID] = len(lost)
			lost = append(lost, LostApps{Product: p.ID, Apps: gone})
		}
	}
	if len(lost) == 0 {
		return nil, 0, nil
	}
	slots, err := s.slotConsents(ctx, "")
	if err != nil {
		return nil, 0, err
	}
	for _, x := range slots {
		if x.Unreadable {
			unread++
		}
		for _, e := range x.Consents {
			i, ok := at[e.Consumer.ID]
			switch {
			case !ok || e.Consumer.Kind != store.ConsumerProduct:
			case e.Withdrawn && s.st.TakesOrders(): // it stands whatever product the list names (MayUse)
			case e.Withdrawn:
				lost[i].Withdrawn++
			default:
				lost[i].SignIns++
			}
		}
	}
	return slices.DeleteFunc(lost, func(p LostApps) bool { return p.SignIns+p.Withdrawn == 0 }), unread, nil
}

// SetHostList replaces the host's list as the local operator (`kelso-broker host-list apply`). It reports whether the list
// changed; a change is logged as kind "settings", id "host-list". A credential's consents stay as they are: they name a
// product, not its apps (LostApps).
func (s *State) SetHostList(l brokerlocal.HostList) (bool, error) {
	if s.poolList != nil {
		return false, ErrPoolsList
	}
	if len(l.SignInServers) != 0 {
		return false, errors.New("sign_in_servers is a pool setting: use kelso-broker pool sign-in-servers apply")
	}
	l.V = brokerlocal.Version
	next, err := brokerlocal.MarshalHostList(l)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	err = s.update(func(tx *store.Tx) error {
		old := tx.Meta(metaHostList)
		if len(old) == 0 {
			if old, err = brokerlocal.MarshalHostList(brokerlocal.HostList{V: brokerlocal.Version}); err != nil {
				return err
			}
		}
		if bytes.Equal(old, next) {
			return nil
		}
		changed = true
		if err := tx.PutMeta(metaHostList, next); err != nil {
			return err
		}
		pd, nd := sha256.Sum256(old), sha256.Sum256(next)
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindSettings,
			ID: brokerlocal.HostListID, PrevDigest: pd[:], NewDigest: nd[:], Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	return changed, err
}

// BeginHostList has to succeed before anybody uses the store. It writes the number of the list with which the store begins, once:
// a store without a number counts as new, and the changes before its first note as older than it.
func (s *State) BeginHostList() error {
	if s.poolLists == nil {
		return nil
	}
	begun := false
	if err := s.st.View(func(tx *store.Tx) error { begun = tx.Meta(metaHostListNoted) != nil; return nil }); err != nil || begun {
		return err
	}
	return s.NoteHostList()
}

// NoteHostList writes the changes of the pool's list that this store hasn't noted into its change log, one after the other, as
// SetHostList does for a broker's own. The list counts without it. A store that wasn't in use, or couldn't write, catches up the
// next time. One that missed more than the pool keeps has an entry with the code changes_missing in their place.
func (s *State) NoteHostList() error {
	if s.poolLists == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changes, err := s.poolLists()
	if err != nil {
		return err
	}
	none, err := brokerlocal.HostListDigest(brokerlocal.HostList{Hosted: true})
	if err != nil {
		return err
	}
	last := store.ListChange{Next: none}
	if len(changes) > 0 {
		last = changes[len(changes)-1]
	}
	var have []byte
	if err := s.st.View(func(tx *store.Tx) error { have = tx.Meta(metaHostListNoted); return nil }); err != nil {
		return err
	}
	now := append(binary.BigEndian.AppendUint64(nil, last.Number), last.Next...)
	if bytes.Equal(have, now) {
		return nil
	}
	return s.update(func(tx *store.Tx) error {
		entry := func(prev, next []byte, code string) error {
			return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindSettings,
				ID: brokerlocal.HostListID, PrevDigest: prev, NewDigest: next, Outcome: brokerlocal.OutcomeAppliedLocally, Code: code})
		}
		if len(have) != len(now) {
			// The store's first look. What the list was before the store came is no change of it.
			changes = nil
			if !bytes.Equal(last.Next, none) {
				changes = []store.ListChange{{Prev: none, Next: last.Next}}
			}
		} else {
			number, digest := binary.BigEndian.Uint64(have[:8]), have[8:]
			i := slices.IndexFunc(changes, func(c store.ListChange) bool { return c.Number > number })
			if i < 0 {
				i = len(changes)
			}
			from := last.Next // where what the pool still has goes on
			if i < len(changes) {
				from = changes[i].Prev
			}
			follows := i < len(changes) && changes[i].Number == number+1 || last.Number == number
			if !follows || !bytes.Equal(digest, from) { // too far behind, or the pool's register comes from another backup
				if err := entry(digest, from, brokerlocal.CodeChangesMissing); err != nil {
					return err
				}
			}
			changes = changes[i:]
		}
		for _, c := range changes {
			if err := entry(c.Prev, c.Next, ""); err != nil {
				return err
			}
		}
		return tx.PutMeta(metaHostListNoted, now)
	})
}
