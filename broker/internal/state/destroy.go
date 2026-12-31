package state

import (
	"context"
	"errors"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func retiredSignIn() *ChangeError {
	return refuse(grant.RefusalGenerationRetired, "the sign-in was destroyed or replaced meanwhile: start another one")
}

// NewGeneration gives a sign-in its number in a broker pool's store, and 0 in an ordinary one.
func (s *State) NewGeneration() (uint64, error) {
	if !s.st.Managed() {
		return 0, nil
	}
	n, err := s.st.NewGeneration()
	if err != nil {
		return 0, refuse(grant.RefusalStoreUnavailable, "")
	}
	return n, nil
}

// SignInOpen refuses a sign-in whose generation is retired, so that its code isn't exchanged for a token nobody keeps.
// The commit checks again: a destruction may come while the code is exchanged.
func (s *State) SignInOpen(con, slot string, generation uint64) error {
	var retired bool
	if err := s.st.View(func(tx *store.Tx) error {
		var err error
		retired, err = tx.Retired(con, slot, generation)
		return err
	}); err != nil {
		return refuse(grant.RefusalStoreUnavailable, "")
	}
	if retired {
		return retiredSignIn()
	}
	return nil
}

// destroyRetired destroys the keys of what a change replaced or deleted in a broker pool's store. Every change that takes a
// credential away calls it. A failure is made up for by the next change or the next start.
func (s *State) destroyRetired(ctx context.Context) {
	if s.st.Managed() {
		_ = s.st.DestroyRetired(ctx)
	}
}

// CaughtUp writes down what the store did before it could be used (store.CatchUp), as destroy does for an order that comes to one
// in use. After a failure or a crash the next call makes up for it.
func (s *State) CaughtUp() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var orders []store.Order
	if err := s.st.View(func(tx *store.Tx) (err error) { orders, err = tx.Unwritten(); return err }); err != nil || len(orders) == 0 {
		return err
	}
	return s.update(func(tx *store.Tx) error {
		for _, o := range orders {
			var d []byte
			if rec, ok, err := tx.Record(o.Connection); err != nil {
				return err
			} else if ok {
				d = recordDigest(rec)
			}
			if err := s.dropCopies(tx, o.Connection); err != nil {
				return err
			}
			if err := s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceTunnel, Kind: brokerlocal.KindCredential, ID: o.Connection,
				Op: OpDestroy, Generation: o.UpTo, PrevDigest: d, NewDigest: d, Outcome: brokerlocal.OutcomeApplied}); err != nil {
				return err
			}
		}
		return tx.Written(orders)
	})
}

// destroy carries out "destroy up to a generation" (37 Destroying a credential). A nil error confirms it. After any other
// answer the sign-ins are retired as far as the store could write that, and the order has to come again. The account pin
// and the connection stay. A connection or slot that the store doesn't know has nothing left to destroy; its number is
// never given again. newer is the number of a newer sign-in that the slot holds, which this order doesn't reach, 0 for none.
func (s *State) destroy(ctx context.Context, con, slot string, upTo uint64) (newer uint64, err error) {
	if !s.st.TakesOrders() {
		return 0, refuse(grant.RefusalLocalOnly, "")
	}
	if !brokerlocal.ValidConnectionID(con) || !brokerlocal.ValidSlot(slot) {
		return 0, refuse(grant.RefusalRequestMismatch, "connection or slot")
	}
	var order uint64
	s.mu.Lock()
	err = s.update(func(tx *store.Tx) error {
		rec, ok, err := tx.Record(con)
		if err != nil {
			return err
		}
		var d []byte
		if ok {
			d = recordDigest(rec)
		}
		had, hadOne, err := tx.CredentialMeta(con, slot)
		if err != nil {
			return err
		}
		if newer = 0; hadOne && had.Generation > upTo {
			newer = had.Generation
		}
		before, err := tx.Retired(con, slot, upTo)
		if err != nil {
			return err
		}
		if order, err = tx.RetireUpTo(con, slot, upTo); err != nil {
			return err
		}
		after, err := tx.Retired(con, slot, upTo)
		if err != nil {
			return err
		}
		if err := s.dropCopies(tx, con); err != nil {
			return err
		}
		if before == after && (!hadOne || newer > 0) {
			return nil // repeated: the log says once what went, and the receipts name every order
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceTunnel, Kind: brokerlocal.KindCredential, ID: con,
			Op: OpDestroy, Generation: upTo, PrevDigest: d, NewDigest: d, Outcome: brokerlocal.OutcomeApplied})
	})
	s.mu.Unlock()
	switch {
	case Code(err) != "":
		return 0, err
	case errors.Is(err, store.ErrInvalid):
		return 0, refuse(grant.RefusalRequestMismatch, "generation")
	case err != nil:
		return 0, refuse(grant.RefusalStoreUnavailable, "")
	}
	if err := s.st.ReplaceKey(ctx, order); err != nil {
		return 0, refuse(grant.RefusalStoreUnavailable, "")
	}
	return newer, nil
}
