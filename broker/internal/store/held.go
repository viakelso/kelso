package store

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
)

// This file opens a broker pool's store in two steps (37 After a restore). A file may be older than what the gateway saw:
// it then has credentials that were destroyed since, and would give numbers again. So an enrolled store opens held, which
// changes no key and allows no use, and CatchUp ends that with what the gateway knows.

var (
	// ErrHeld is returned for any use of an enrolled store before CatchUp.
	ErrHeld = errors.New("store: held until the gateway said what was destroyed")
	// ErrKeyUnknown is returned by CatchUp when the backend doesn't have this store's key: the file or the backend is older
	// than the other. A new key would destroy the one that the newer file needs, so only the host decides.
	ErrKeyUnknown = errors.New("store: the key backend doesn't have this store's key")
	// ErrNoOrders is returned for the gateway's order to destroy in the store of an ordinary workspace.
	ErrNoOrders = errors.New("store: an ordinary workspace's store takes no orders to destroy")
)

var (
	keyEnrolment = []byte("enrolment")
	keyKeyCheck  = []byte("key_check") // wrapped with the store key: tells it from another key of the same name
)

const keyCheckAAD = "kelso.store-key-check.v1"

// Enrolment is what a pool's host fixed when it enrolled a workspace (37 Broker pool). It is written into the new file, and
// the file never opens with another one.
type Enrolment struct {
	ID       string `cbor:"id"`       // the host's own name for this enrolment
	Pool     string `cbor:"pool"`     // the pool's broker id
	Broker   string `cbor:"broker"`   // the store's broker id
	App      string `cbor:"app"`      // the managing app, "" for an ordinary workspace
	Ordinary bool   `cbor:"ordinary"` // an ordinary workspace, whose credentials the gateway can't order destroyed
	KeySpace string `cbor:"key_space"`
}

func (e Enrolment) check() error {
	switch {
	case e.ID == "" || e.Pool == "" || e.Broker == "":
		return fmt.Errorf("%w: the enrolment needs its id, pool and broker", ErrInvalid)
	case e.Ordinary != (e.App == ""):
		return fmt.Errorf("%w: a workspace has a managing app or is an ordinary one", ErrInvalid)
	case !validKeySpace(e.KeySpace):
		return fmt.Errorf("%w: key space", ErrInvalid)
	}
	return nil
}

func validKeySpace(name string) bool {
	id, ok := strings.CutPrefix(name, keySpacePrefix)
	b, err := hex.DecodeString(id)
	return ok && err == nil && len(b) == 16
}

// enrol writes the enrolment into a new file, and compares it with an existing one's.
func (s *Store) enrol(meta *bolt.Bucket, isNew bool) error {
	have := meta.Get(keyEnrolment)
	if s.enrolment == nil {
		if have != nil {
			return fmt.Errorf("%w: a broker pool enrolled this store and opens it", ErrInvalid)
		}
		return nil
	}
	want, err := dcbor.Marshal(*s.enrolment)
	if err != nil {
		return err
	}
	if isNew {
		return meta.Put(keyEnrolment, want)
	}
	if string(have) != string(want) {
		return fmt.Errorf("%w: the store belongs to another enrolment", ErrInvalid)
	}
	return nil
}

// TakesOrders reports whether the gateway may order this store's credentials destroyed.
func (s *Store) TakesOrders() bool {
	return s.managed && (s.enrolment == nil || !s.enrolment.Ordinary)
}

// Order is "destroy up to a number" for one slot of a connection.
type Order struct {
	Connection, Slot string
	UpTo             uint64
}

// Standing is what a store and the gateway tell each other before the store is used.
type Standing struct {
	Highest uint64  // the newest number of a sign-in
	Retired []Order // by connection and slot
}

// Standing returns what the store knows, also while it is held. A slot whose credential went without an order, by the host
// for example, counts as retired up to its newest sign-in.
func (s *Store) Standing() (Standing, error) {
	var out Standing
	err := s.view(func(t *Tx) error {
		if !s.managed {
			return ErrNotManaged
		}
		out.Highest = t.number(keyGiven)
		return t.tx.Bucket(bucketGenerations).ForEach(func(k, _ []byte) error {
			con, slot, _ := strings.Cut(string(k), "\x00")
			if slot == otherSlots {
				return nil // no sign-in was ever stored there
			}
			r, err := t.slotRow(con, slot)
			if err != nil {
				return err
			}
			upTo := r.Retired
			if t.tx.Bucket(bucketCreds).Get(k) == nil {
				upTo = max(upTo, r.Newest)
			}
			if upTo > 0 {
				out.Retired = append(out.Retired, Order{con, slot, upTo})
			}
			return nil
		})
	})
	return out, err
}

// CatchUp carries out what the gateway knows and the store may have missed, and ends the hold. No number up to the
// gateway's highest is given again, every order is carried out, and the backend keeps no key of the store but its present
// one, also when no order was new: a keyring that came back can hold older ones. The word counts as a whole or not at all.
// After a failure a held store stays held, and CatchUp can be repeated. A store in use takes it too, when the pool connects
// again.
//
// newKey is the host's decision to go on without a key that the backend doesn't have (ErrKeyUnknown).
func (s *Store) CatchUp(ctx context.Context, word Standing, newKey bool) error {
	if !s.managed {
		return ErrNotManaged
	}
	err := s.checkKey(ctx)
	lost := newKey && errors.Is(err, ErrKeyUnknown)
	if err != nil && !lost {
		return err
	}
	var order uint64
	if err := s.update(func(t *Tx) error {
		if err := t.raise(word.Highest); err != nil {
			return err
		}
		change := lost
		for _, o := range word.Retired {
			if o.UpTo > word.Highest {
				return fmt.Errorf("%w: an order beyond the highest number", ErrInvalid)
			}
			deleted, err := t.retireUpTo(o.Connection, o.Slot, o.UpTo)
			if err != nil {
				return err
			}
			change = change || deleted
		}
		if order = t.number(keyRetired); !change {
			return nil
		}
		var err error
		order, err = t.retire()
		return err
	}); err != nil {
		return err
	}
	if err := s.ensureKey(ctx); err != nil {
		return err
	}
	if err := s.replaceKey(ctx, order); err != nil {
		return err
	}
	if err := s.destroyOtherKeys(ctx); err != nil {
		return err
	}
	s.held.Store(false)
	return nil
}

// raise makes sure that no number up to n is given again. Its bound is RetireUpTo's.
func (t *Tx) raise(n uint64) error {
	given := t.number(keyGiven)
	if n > MaxGeneration || n > given+maxAhead {
		return fmt.Errorf("%w: highest number", ErrInvalid)
	}
	if n <= given {
		return nil
	}
	return t.putNumber(keyGiven, n)
}

// presentKey is the reference of the store key, "" for a store that has none yet.
func (s *Store) presentKey() (kref string, err error) {
	err = s.view(func(t *Tx) error { kref = string(t.tx.Bucket(bucketMeta).Get(keyStoreKey)); return nil })
	return kref, err
}

// putStoreKey makes ref the store key, together with what recognises it.
func (t *Tx) putStoreKey(ctx context.Context, ref keywrap.KeyRef) error {
	kref, err := aead.MarshalKeyRef(ref)
	if err != nil {
		return err
	}
	w, err := t.s.kw.Wrap(ctx, ref, make([]byte, aead.KeySize), []byte(keyCheckAAD))
	if err != nil {
		return fmt.Errorf("store: check value of the store key: %w", err)
	}
	m := t.tx.Bucket(bucketMeta)
	if err := m.Put(keyKeyCheck, w.Ciphertext); err != nil {
		return err
	}
	return m.Put(keyStoreKey, []byte(kref))
}

// checkKey returns ErrKeyUnknown if the backend doesn't have the store key. A new store has none to miss. The reference
// isn't enough: two copies of a keyring count their versions on alike.
func (s *Store) checkKey(ctx context.Context) error {
	s.keyChange.Lock() // or a key that is just being replaced looks lost
	defer s.keyChange.Unlock()
	if kref, err := s.presentKey(); err != nil || kref == "" {
		return err
	}
	ref, err := s.storeKey(ctx)
	if err != nil {
		return err
	}
	var sum []byte
	if err := s.view(func(t *Tx) error {
		sum = append(sum, t.tx.Bucket(bucketMeta).Get(keyKeyCheck)...)
		return nil
	}); err != nil {
		return err
	}
	_, err = s.kw.Unwrap(ctx, keywrap.WrappedKey{Ref: ref, Ciphertext: sum}, []byte(keyCheckAAD))
	if errors.Is(err, keywrap.ErrNotFound) || errors.Is(err, keywrap.ErrUnwrap) {
		return ErrKeyUnknown
	}
	if err != nil {
		return fmt.Errorf("store: credential key unavailable: %w", err)
	}
	return nil
}

// destroyOtherKeys destroys every version of the store's key but the present one.
func (s *Store) destroyOtherKeys(ctx context.Context) error {
	s.keyChange.Lock()
	defer s.keyChange.Unlock()
	ref, err := s.storeKey(ctx)
	if err != nil {
		return err
	}
	if err := s.kw.(keywrap.VersionDestroyer).DestroyOthers(ctx, ref); err != nil { // checked by Open
		return fmt.Errorf("store: destroy older store keys: %w", err)
	}
	return nil
}
