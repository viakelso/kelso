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

// HostList returns the host's list, an empty one when none is set.
func (s *State) HostList() (brokerlocal.HostList, error) {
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
}

// LostApps tells what l would take from products, with the sign-ins that name them, and of how many credentials that can't be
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
	type slot struct{ con, slot string }
	var slots []slot
	if err := s.st.View(func(tx *store.Tx) error {
		recs, err := tx.Records()
		for _, r := range recs {
			for _, m := range tx.Credentials(r.ID) {
				if m.Kind == store.KindOAuth2 {
					slots = append(slots, slot{r.ID, m.Slot})
				}
			}
		}
		return err
	}); err != nil {
		return nil, 0, refuse(grant.RefusalStoreUnavailable, "")
	}
	for _, x := range slots {
		c, err := s.st.Credential(ctx, x.con, x.slot)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			unread++
			continue
		}
		c.Secret.Clear()
		if err := s.st.View(func(tx *store.Tx) error {
			states, err := tx.Consents(x.con, x.slot, c.Consents)
			for _, e := range states {
				if i, ok := at[e.Consumer.ID]; ok && e.Consumer.Kind == store.ConsumerProduct && !e.Withdrawn {
					lost[i].SignIns++
				}
			}
			return err
		}); err != nil {
			unread++
		}
	}
	return slices.DeleteFunc(lost, func(p LostApps) bool { return p.SignIns == 0 }), unread, nil
}

// SetHostList replaces the host's list as the local operator (`kelso-broker host-list apply`). It reports whether the list
// changed; a change is logged as kind "settings", id "host-list". A credential's consents stay as they are: they name a
// product, not its apps (LostApps).
func (s *State) SetHostList(l brokerlocal.HostList) (bool, error) {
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
