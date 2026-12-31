package store

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
)

// This file opens a broker pool's store in two steps (37 After a restore). A file may be older than what the gateway saw:
// it then has credentials that were destroyed since, and would give numbers again. So an enrolled store opens held, which
// changes no key and allows no use, and CatchUp ends that with what the gateway knows.

var (
	// ErrHeld is returned for any use of an enrolled store before CatchUp.
	ErrHeld = errors.New("store: held until the gateway said what was destroyed")
	// ErrKeyUnknown is returned for an enrolled store when the backend doesn't have its key, or has one that the file
	// doesn't explain: the file or the backend is older than the other. Going on would destroy a key that the newer file
	// needs, so only the host decides.
	ErrKeyUnknown = errors.New("store: the store and the keys in the key backend don't belong together")
	// ErrNoStore is returned for an enrolled store whose file is missing or empty, unless it is to be created.
	ErrNoStore = errors.New("store: the enrolled store's file is missing or empty")
	// ErrNoOrders is returned for the gateway's order to destroy in the store of an ordinary workspace.
	ErrNoOrders = errors.New("store: an ordinary workspace's store takes no orders to destroy")
)

var (
	keyEnrolment = []byte("enrolment")
	keyKeyCheck  = []byte("key_check") // wrapped with the store key: tells it from another key of the same name
	keyNew       = []byte("new")       // from the making of the file until it has its first key
	keySum       = []byte("sum")       // checksum of all that check compares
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

// ManagingApp is the app that manages the workspace, by the pool's enrolment, "" when there is none.
func (s *Store) ManagingApp() string {
	if s.enrolment == nil {
		return ""
	}
	return s.enrolment.App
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
// for example, counts as retired up to its newest sign-in, and one with a credential up to the number before it. It
// returns ErrCorrupt for a damaged file.
func (s *Store) Standing() (Standing, error) {
	var out Standing
	err := s.view(func(t *Tx) error {
		if !s.managed {
			return ErrNotManaged
		}
		if err := t.check(); err != nil {
			return err
		}
		out.Highest = t.number(keyGiven)
		return t.tx.Bucket(bucketGenerations).ForEach(func(k, _ []byte) error {
			con, slot, _ := strings.Cut(string(k), "\x00")
			if slot == otherSlots || slot == brokerlocal.SlotApp {
				return nil // no sign-in was ever stored there, or no order can name it
			}
			r, err := t.slotRow(con, slot)
			if err != nil {
				return err
			}
			upTo := r.Newest
			if t.tx.Bucket(bucketCreds).Get(k) != nil {
				upTo-- // the newest one is in use
			}
			upTo = max(upTo, r.Retired)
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
// again: then a damaged credential doesn't stop the orders, only the key change and with it their confirmation.
//
// It destroys no key that the file doesn't explain (checkKeys) and changes nothing in a damaged file (ErrCorrupt). newKey is
// the host's decision to go on after ErrKeyUnknown with a new key, without what no key in the backend opens.
func (s *Store) CatchUp(ctx context.Context, word Standing, newKey bool) error {
	if !s.managed {
		return ErrNotManaged
	}
	inUse := !s.held.Load()
	goesOn := func(err error) bool { return err == nil || inUse && errors.Is(err, errRow) } // replaceKey looks again
	if err := s.view((*Tx).check); !goesOn(err) {
		return s.holdIf(err)
	}
	err := s.checkKeys(ctx, word.Highest)
	lost := newKey && errors.Is(err, ErrKeyUnknown)
	if !lost && !goesOn(err) {
		return s.holdIf(err)
	}
	if lost {
		s.held.Store(true) // until the new key is there, also if it was in use
	}
	var order uint64
	if err := s.update(func(t *Tx) error {
		// With a higher number at the gateway this file is the older one, and a newer file may have what the orders name.
		change := lost || len(word.Retired) > 0 && word.Highest > t.number(keyGiven)
		if err := t.raise(word.Highest); err != nil {
			return err
		}
		var strangers []Order
		for _, o := range word.Retired {
			if o.UpTo > word.Highest {
				return fmt.Errorf("%w: an order beyond the highest number", ErrInvalid)
			}
			had := t.stored(o.Connection, o.Slot)
			seen, err := t.retireUpTo(o.Connection, o.Slot, o.UpTo)
			if err != nil {
				return err
			}
			if had && !t.stored(o.Connection, o.Slot) {
				if err := t.setWent(o.Connection, o.Slot, o.UpTo); err != nil {
					return err
				}
			}
			change = change || seen == orderNew
			if seen == orderStranger {
				strangers = append(strangers, o)
			}
		}
		if len(strangers) > 0 {
			isNew, err := t.putStrangers(strangers)
			if err != nil {
				return err
			}
			change = change || isNew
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
	if err := s.replaceKey(ctx, order); err != nil {
		return err
	}
	s.keyChange.Lock()
	err = s.destroyOtherKeys(ctx)
	s.keyChange.Unlock()
	if err != nil {
		return err
	}
	s.held.Store(false)
	return nil
}

// Unwritten returns the orders that took a credential away in CatchUp and that nobody has written down yet. The store itself can't:
// what else depends on a credential isn't in use then.
func (t *Tx) Unwritten() ([]Order, error) {
	var out []Order
	err := t.tx.Bucket(bucketGenerations).ForEach(func(k, _ []byte) error {
		con, slot, _ := strings.Cut(string(k), "\x00")
		r, err := t.slotRow(con, slot)
		if err == nil && r.Went > 0 {
			out = append(out, Order{con, slot, r.Went})
		}
		return err
	})
	return out, err
}

// Written ends what Unwritten says of these orders.
func (t *Tx) Written(orders []Order) error {
	for _, o := range orders {
		if err := t.setWent(o.Connection, o.Slot, 0); err != nil {
			return err
		}
	}
	return nil
}

func (t *Tx) setWent(con, slot string, upTo uint64) error {
	r, err := t.slotRow(con, slot)
	if err != nil {
		return err
	}
	r.Went = upTo
	return t.putSlotRow(r)
}

func (t *Tx) stored(con, slot string) bool {
	return t.tx.Bucket(bucketCreds).Get(credKey(con, slot)) != nil
}

// putStrangers remembers the orders that leave no row, all by one digest, so that names nobody knows can't fill the store. It
// reports whether they differ from the ones before: without it each connection of the pool would change the key again.
func (t *Tx) putStrangers(orders []Order) (bool, error) {
	slices.SortFunc(orders, func(a, b Order) int {
		return cmp.Or(strings.Compare(a.Connection, b.Connection), strings.Compare(a.Slot, b.Slot), cmp.Compare(a.UpTo, b.UpTo))
	})
	h := sha256.New()
	for _, o := range orders { // no name has a NUL
		h.Write([]byte(o.Connection + "\x00" + o.Slot + "\x00"))
		h.Write(binary.BigEndian.AppendUint64(nil, o.UpTo))
	}
	m, sum := t.tx.Bucket(bucketMeta), h.Sum(nil)
	if bytes.Equal(m.Get(keyStrangers), sum) {
		return false, nil
	}
	t.unsummed = true
	return true, m.Put(keyStrangers, sum)
}

// holdIf takes a store out of use that only the host can bring back.
func (s *Store) holdIf(err error) error {
	if errors.Is(err, ErrKeyUnknown) || errors.Is(err, ErrCorrupt) && !errors.Is(err, errRow) {
		s.held.Store(true)
	}
	return err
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
	t.unsummed = true
	m := t.tx.Bucket(bucketMeta)
	if err := m.Put(keyKeyCheck, w.Ciphertext); err != nil {
		return err
	}
	return m.Put(keyStoreKey, []byte(kref))
}

// checkKeys returns ErrKeyUnknown unless the backend has the store's key and the file explains every other one there: an
// older version, or the one its own open key change was about to make. Any other belongs to a newer file. highest is what
// the gateway knows, 0 if it wasn't asked. It is ErrKeyUnknown too when a credential needs one of the other keys: the file
// and the backend are each whole, but from different times.
func (s *Store) checkKeys(ctx context.Context, highest uint64) error {
	s.keyChange.Lock() // or a key that is just being made looks like another file's
	defer s.keyChange.Unlock()
	var present keywrap.KeyRef
	var sum []byte
	var plan keyPlan
	var given uint64
	var isNew bool
	var others []credRow
	var damaged error
	if err := s.view(func(t *Tx) error {
		plan, _ = t.plan()
		given = t.number(keyGiven)
		if isNew = t.isNew(); isNew {
			return nil
		}
		m := t.tx.Bucket(bucketMeta)
		sum = bytes.Clone(m.Get(keyKeyCheck))
		var err error
		if present, err = t.s.ownKey(string(m.Get(keyStoreKey))); err != nil {
			return err
		}
		return t.eachCredential(func(r credRow, err error) error {
			switch {
			case errors.Is(err, errRow):
				damaged = err // after the keys, which say more
			case err != nil:
				return err
			case r.KRef != string(m.Get(keyStoreKey)):
				others = append(others, r)
			}
			return nil
		})
	}); err != nil {
		return err
	}
	found := isNew
	for _, r := range s.versions() {
		switch {
		case !isNew && r == present:
			found = true
		case !isNew && r.KeyID == present.KeyID && r.Version < present.Version:
		case (isNew || r.KeyID == present.KeyID) && uint64(r.Version) == plan.Version && highest <= given:
			// With a higher number the file is older than what the gateway saw, and a newer one may use that key.
		default:
			return ErrKeyUnknown
		}
	}
	if !found {
		return ErrKeyUnknown
	}
	if isNew {
		return nil
	}
	// The name isn't enough: two copies of a keyring count their versions on alike.
	if opened, err := s.unwraps(ctx, keywrap.WrappedKey{Ref: present, Ciphertext: sum}, []byte(keyCheckAAD)); err != nil {
		return err
	} else if !opened {
		return ErrKeyUnknown
	}
	for _, r := range others { // one that no key opens any more is lost, and stops nothing
		ref, err := s.ownKey(r.KRef)
		if err != nil {
			return err
		}
		if opened, err := s.unwraps(ctx, keywrap.WrappedKey{Ref: ref, Ciphertext: r.WDEK}, s.aad(r.Con, r.Slot, r.Kind, r.Version)); err != nil {
			return err
		} else if opened {
			return fmt.Errorf("%w: a credential needs another key than the store's", ErrKeyUnknown)
		}
	}
	return damaged
}

// unwraps reports whether the backend has the key that wrapped w. A backend that is away is an error.
func (s *Store) unwraps(ctx context.Context, w keywrap.WrappedKey, aad []byte) (bool, error) {
	dek, err := s.kw.Unwrap(ctx, w, aad)
	clear(dek)
	if errors.Is(err, keywrap.ErrNotFound) || errors.Is(err, keywrap.ErrUnwrap) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: credential key unavailable: %w", err)
	}
	return true, nil
}
