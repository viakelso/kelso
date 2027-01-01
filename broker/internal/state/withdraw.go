package state

import (
	"context"
	"errors"
	"slices"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// SlotConsents is who may use the credential of a slot, as this broker recorded it. A slot that has neither a credential nor
// a withdrawal has none.
type SlotConsents struct {
	Connection, Connector, Slot string
	Kind                        string // store.KindToken or KindOAuth2, "" without a credential
	App                         *store.App
	Consents                    []store.ConsentState
	// Unreadable says that the credential or a withdrawal can't be read, so Consents isn't all of them.
	Unreadable bool
}

// Consents lists the consents of a connection's credentials, or of all for "".
func (s *State) Consents(ctx context.Context, con string) ([]SlotConsents, error) {
	return s.slotConsents(ctx, con)
}

func (s *State) slotConsents(ctx context.Context, con string) ([]SlotConsents, error) {
	var slots []SlotConsents
	if err := s.st.View(func(tx *store.Tx) error {
		recs, err := tx.Records()
		if err != nil {
			return err
		}
		for _, r := range recs {
			if con != "" && r.ID != con {
				continue
			}
			for _, slot := range slotsOf(tx, r) {
				slots = append(slots, SlotConsents{Connection: r.ID, Connector: r.Connector, Slot: slot})
			}
		}
		return nil
	}); err != nil {
		return nil, refuse(grant.RefusalStoreUnavailable, "")
	}
	if con != "" && len(slots) == 0 {
		return nil, refuse(brokerlocal.CodeInvalidObject, "unknown connection")
	}
	out := slots[:0]
	for _, x := range slots {
		c, err := s.st.Credential(ctx, x.Connection, x.Slot)
		if ctx.Err() != nil { // else each one that is left would count as unreadable
			c.Secret.Clear()
			return nil, ctx.Err()
		}
		switch {
		case err == nil:
			c.Secret.Clear()
			x.Kind, x.App = c.Kind, c.App
		case !errors.Is(err, store.ErrNotFound):
			x.Unreadable = true
		}
		if err := s.st.View(func(tx *store.Tx) (err error) {
			x.Consents, err = tx.Consents(x.Connection, x.Slot, c.Consents)
			return err
		}); err != nil {
			x.Consents, x.Unreadable = nil, true // the other slots are listed all the same
		}
		if x.Kind != "" || x.Unreadable || len(x.Consents) > 0 {
			out = append(out, x)
		}
	}
	return out, nil
}

// slotsOf are the slots of a connection that can hold consents. An upgrade may have left a credential or a withdrawal in one
// that the record no longer names.
func slotsOf(tx *store.Tx, r brokerlocal.ConnectionRecord) []string {
	out := slices.Concat(r.Slots, tx.ConsentSlots(r.ID))
	for _, m := range tx.Credentials(r.ID) {
		out = append(out, m.Slot)
	}
	slices.Sort(out)
	return slices.DeleteFunc(slices.Compact(out), brokerlocal.IsAppSlot)
}

// Withdrawal is what WithdrawConsent did.
type Withdrawal struct {
	UpTo uint64 // every consent up to this number, which the same withdrawal needs again after a restore
	// Newer says that the slot has a credential that the withdrawal doesn't refuse the consumer: it agreed again after that number.
	Newer bool
	Had   bool // the credential has a consent of the consumer, withdrawn or not
	// Unreadable says that the credential doesn't open, so neither of these is known. The withdrawal holds all the same.
	Unreadable bool
	PasteEnds  bool // entering a token ends it, not only a sign-in
}

// WithdrawConsent withdraws a consumer's consent to the credential of a slot as the local operator, up to a number or, for 0,
// every one given so far. That includes those of sign-ins and tokens under way. Only a later act of the consumer ends it.
// The answer is read after the withdrawal is stored, so that it is true of whatever credential the slot has by then.
func (s *State) WithdrawConsent(ctx context.Context, con, slot string, whose store.Consumer, upTo uint64) (Withdrawal, error) {
	managed := s.st.TakesOrders()
	if managed && whose == store.Workspace {
		return Withdrawal{}, refuse(brokerlocal.CodeInvalidObject, "an app manages this workspace, so its only consumer is that app's "+
			"product, and a withdrawal for the workspace would refuse everybody with nothing to end it: withdraw the product's consent")
	}
	upTo, err := s.withdraw(con, slot, whose, upTo)
	if err != nil {
		return Withdrawal{}, err
	}
	if s.withdrawn != nil {
		s.withdrawn()
	}
	out := Withdrawal{UpTo: upTo, PasteEnds: managed || whose == store.Workspace}
	c, err := s.st.Credential(ctx, con, slot)
	c.Secret.Clear()
	if errors.Is(err, store.ErrNotFound) {
		return out, nil
	}
	var have []store.ConsentState
	if err == nil {
		err = s.st.View(func(tx *store.Tx) (err error) { have, err = tx.Consents(con, slot, c.Consents); return err })
	}
	if err != nil {
		out.Unreadable = true
		return out, nil
	}
	out.Had = slices.ContainsFunc(c.Consents, func(e store.Consent) bool { return e.Consumer == whose }) || c.Kind == store.KindToken && out.PasteEnds
	out.Newer = !slices.ContainsFunc(have, func(e store.ConsentState) bool { return e.Consumer == whose && e.Withdrawn })
	return out, nil
}

// withdraw stores the withdrawal and logs it. It returns the number it holds up to.
func (s *State) withdraw(con, slot string, whose store.Consumer, upTo uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endNumbers(con, "") // what was sealed until now comes from before the withdrawal, whenever it arrives
	err := s.update(func(tx *store.Tx) error {
		rec, ok, err := tx.Record(con)
		switch {
		case err != nil:
			return err
		case !ok:
			return refuse(brokerlocal.CodeInvalidObject, "unknown connection")
		case !slices.Contains(slotsOf(tx, rec), slot):
			return refuse(brokerlocal.CodeInvalidObject, "the connection has no such credential slot")
		}
		if upTo == 0 {
			upTo = max(tx.ConsentsGiven(), 1)
		}
		if err := tx.WithdrawConsent(con, slot, whose, upTo); err != nil {
			if errors.Is(err, store.ErrInvalid) {
				return refuse(brokerlocal.CodeInvalidObject, "product or consent number")
			}
			return err
		}
		d := recordDigest(rec)
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindCredential, ID: con,
			Op: opWithdraw, Generation: upTo, PrevDigest: d, NewDigest: d, Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	return upTo, err
}
