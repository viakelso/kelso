package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// metaHostList is the store meta key of the host's list (dCBOR host-list).
const metaHostList = "host_list"

// metaHostListNoted is the store meta key of the digest of the pool's list that the change log has last (NoteHostList).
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

// NoteHostList writes a change of the pool's list into this store's change log, as SetHostList does for a broker's own. The list
// counts without it; a store that wasn't in use when the list changed notes it when it is opened.
func (s *State) NoteHostList() error {
	if s.poolList == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.HostList()
	if err != nil {
		return err
	}
	next, err := hostListDigest(l)
	if err != nil {
		return err
	}
	none, err := hostListDigest(brokerlocal.HostList{V: brokerlocal.Version, Hosted: true})
	if err != nil {
		return err
	}
	noted := func(tx *store.Tx) []byte {
		if d := tx.Meta(metaHostListNoted); d != nil {
			return d
		}
		return none
	}
	same := false
	if err := s.st.View(func(tx *store.Tx) error { same = bytes.Equal(noted(tx), next); return nil }); err != nil || same {
		return err
	}
	return s.update(func(tx *store.Tx) error {
		old := bytes.Clone(noted(tx))
		if err := tx.PutMeta(metaHostListNoted, next); err != nil {
			return err
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindSettings,
			ID: brokerlocal.HostListID, PrevDigest: old, NewDigest: next, Outcome: brokerlocal.OutcomeAppliedLocally})
	})
}

func hostListDigest(l brokerlocal.HostList) ([]byte, error) {
	b, err := brokerlocal.MarshalHostList(l)
	if err != nil {
		return nil, err
	}
	d := sha256.Sum256(b)
	return d[:], nil
}
