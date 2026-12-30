package store

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
)

// This file is what only a broker pool's store has (37 Staged credentials, Destroying a credential): numbered sign-ins,
// a durable record of the retired ones, and destruction by replacing the store key. An ordinary store has none of it.

// FormatManaged is the format version of a pool's store. Such a file is made new and never converted from or to
// FormatVersion, so a broker that doesn't know the retired sign-ins refuses the file instead of filling a slot again.
const FormatManaged = 2

// MaxGeneration is the largest number a sign-in can have: numbers beyond 2^53 aren't exact in JSON.
const MaxGeneration = 1<<53 - 1

// maxAhead is how far an order may be ahead of the numbers the store has given. It is ahead at all only after a restore.
const maxAhead = 1 << 32

var (
	// ErrNotManaged is returned for a pool's operations on an ordinary store.
	ErrNotManaged = errors.New("store: not a broker pool's store")
	// ErrRetired is returned for a credential whose sign-in was replaced, deleted or destroyed.
	ErrRetired = errors.New("store: the sign-in is retired")
	// ErrKeyReplaced is returned by PutCredential when the store key changed since the credential was sealed: seal it
	// again.
	ErrKeyReplaced = errors.New("store: the store key was replaced")
)

var bucketGenerations = []byte("generations")

var (
	keyKeySpace  = []byte("key_space")  // the name of this store's own keys
	keyStoreKey  = []byte("store_key")  // the reference of the key every credential is wrapped with
	keyGiven     = []byte("generation") // the newest number given or named by an order
	keyRetired   = []byte("retired")    // counts retirements
	keyDestroyed = []byte("destroyed")  // the value of retired whose old keys are destroyed
)

// keySpacePrefix begins the name of a pool store's keys. No workspace id begins like this.
const keySpacePrefix = "store_"

// NewKeySpace names the keys of a new pool's store. A destruction destroys every other key under the name, so no two
// stores may share one: an ordinary store's keys are under its workspace, and each pool's store has its own random name.
func NewKeySpace() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails (Go 1.24+)
	return keySpacePrefix + hex.EncodeToString(b[:])
}

// openKeySpaces holds the names in use in this process. Only a copy of a store's file has the same one, and a destruction
// in one of the two would destroy the other's keys.
var openKeySpaces sync.Map

// otherSlots is the slot name of a connection's row for all slots its record doesn't have. An upgrade of the connection may
// bring such a slot back while a sign-in into it is still under way.
const otherSlots = ""

// slotRow is what stays of a slot's sign-ins (dCBOR). It holds no secret, and nothing deletes it.
type slotRow struct {
	V       uint   `cbor:"v"`
	Con     string `cbor:"con"`
	Slot    string `cbor:"slot"`
	Newest  uint64 `cbor:"newest"`  // the newest one ever stored: only a newer one may follow
	Retired uint64 `cbor:"retired"` // all up to this one
}

// Managed reports whether this is a pool's store.
func (s *Store) Managed() bool { return s.managed }

// KeySpace is the name of a pool store's own keys in the key backend, "" for an ordinary store. Deleting the store's keys
// for good goes by this name, not by the workspace's.
func (s *Store) KeySpace() keywrap.WorkspaceID { return keywrap.WorkspaceID(s.keySpace) }

// NewGeneration gives a sign-in its number, before anything is exchanged with the service. It never gives one twice.
func (s *Store) NewGeneration() (uint64, error) {
	var n uint64
	err := s.Update(func(t *Tx) error {
		if !s.managed {
			return ErrNotManaged
		}
		if n = t.number(keyGiven) + 1; n > MaxGeneration {
			return fmt.Errorf("%w: no generation left", ErrInvalid)
		}
		return t.putNumber(keyGiven, n)
	})
	return n, err
}

func (t *Tx) number(key []byte) uint64 {
	if b := t.tx.Bucket(bucketMeta).Get(key); len(b) == 8 {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func (t *Tx) putNumber(key []byte, n uint64) error {
	return t.tx.Bucket(bucketMeta).Put(key, binary.BigEndian.AppendUint64(nil, n))
}

func (t *Tx) slotRow(con, slot string) (slotRow, error) {
	r := slotRow{V: 1, Con: con, Slot: slot}
	v := t.tx.Bucket(bucketGenerations).Get(credKey(con, slot))
	if v == nil {
		return r, nil
	}
	if err := dcbor.Unmarshal(v, &r); err != nil || r.V != 1 || r.Con != con || r.Slot != slot {
		return r, fmt.Errorf("%w: generation row", ErrCorrupt)
	}
	return r, nil
}

func (t *Tx) putSlotRow(r slotRow) error {
	b, err := dcbor.Marshal(r)
	if err != nil {
		return err
	}
	return t.tx.Bucket(bucketGenerations).Put(credKey(r.Con, r.Slot), b)
}

// Retired reports whether the sign-in can't be stored any more. An ordinary store retires none.
func (t *Tx) Retired(con, slot string, generation uint64) (bool, error) {
	if !t.s.managed {
		return false, nil
	}
	r, err := t.slotRow(con, slot)
	if err != nil {
		return false, err
	}
	others, err := t.slotRow(con, otherSlots)
	return generation <= max(r.Newest, r.Retired, others.Retired), err
}

// admit checks a credential's sign-in and key when it is stored, not when it was sealed, and records it. have is the
// slot's credential, if it holds one.
func (t *Tx) admit(row credRow, have *credRow) error {
	if !t.s.managed {
		if row.Gen != 0 {
			return fmt.Errorf("%w: a generation in an ordinary store", ErrInvalid)
		}
		return nil
	}
	if row.Gen == 0 || row.Gen > t.number(keyGiven) {
		return fmt.Errorf("%w: a generation this store didn't give", ErrInvalid)
	}
	// RetireUpTo keeps no row for a connection without a record, so this is what refuses its late sign-ins.
	if _, ok, err := t.Record(row.Con); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("%w: no such connection", ErrInvalid)
	}
	if have == nil || have.Gen != row.Gen { // else a renewal of the one in use
		retired, err := t.Retired(row.Con, row.Slot, row.Gen)
		if err != nil {
			return err
		}
		if retired {
			return ErrRetired
		}
		r, err := t.slotRow(row.Con, row.Slot)
		if err != nil {
			return err
		}
		r.Newest = row.Gen
		if err := t.putSlotRow(r); err != nil {
			return err
		}
		if have != nil {
			if _, err := t.retire(); err != nil {
				return err
			}
		}
	}
	// After the sign-in: a retired one mustn't be sealed again and again.
	if row.KRef != string(t.tx.Bucket(bucketMeta).Get(keyStoreKey)) {
		return ErrKeyReplaced
	}
	return nil
}

// retire notes that a credential went and its key must go too. It returns the order number for ReplaceKey.
func (t *Tx) retire() (uint64, error) {
	n := t.number(keyRetired) + 1
	return n, t.putNumber(keyRetired, n)
}

// RetireUpTo retires every sign-in of the slot up to a number and deletes the credential of one. Nothing brings one
// back. An order may name anything, so a name the store doesn't know leaves no row of its own: its number is never given
// again, and that is enough for a connection without a record, because ids are never reused. The credential is destroyed once ReplaceKey has returned for the order number this returns, also when there was
// nothing left to delete: after a restore a copy with a kept key may exist again.
func (t *Tx) RetireUpTo(con, slot string, upTo uint64) (uint64, error) {
	if _, err := t.retireUpTo(con, slot, upTo); err != nil {
		return 0, err
	}
	return t.retire()
}

// retireUpTo is RetireUpTo without asking for a key change. It reports whether a credential went.
func (t *Tx) retireUpTo(con, slot string, upTo uint64) (deleted bool, err error) {
	if !t.s.managed {
		return false, ErrNotManaged
	}
	if !t.s.TakesOrders() {
		return false, ErrNoOrders
	}
	given := t.number(keyGiven)
	if con == "" || slot == "" || strings.ContainsRune(con+slot, 0) || upTo == 0 || upTo > MaxGeneration || upTo > given+maxAhead {
		return false, fmt.Errorf("%w: connection, slot or generation", ErrInvalid)
	}
	if upTo > given { // an older copy of this store gave them: they mustn't be given again
		if err := t.putNumber(keyGiven, upTo); err != nil {
			return false, err
		}
	}
	row, stored, err := t.credRow(con, slot)
	if err != nil {
		return false, err
	}
	rec, known, err := t.Record(con)
	if err != nil {
		return false, err
	}
	name := slot
	if !stored && !slices.Contains(rec.Slots, slot) && t.tx.Bucket(bucketGenerations).Get(credKey(con, slot)) == nil {
		name = otherSlots
	}
	if known || name == slot {
		r, err := t.slotRow(con, name)
		if err != nil {
			return false, err
		}
		if upTo > r.Retired {
			r.Retired = upTo
			if err := t.putSlotRow(r); err != nil {
				return false, err
			}
		}
	}
	if !stored || row.Gen > upTo {
		return false, nil
	}
	t.goes(con)
	return true, t.tx.Bucket(bucketCreds).Delete(credKey(con, slot))
}

// ReplaceKey destroys what was retired up to order (RetireUpTo): it makes a new store key, wraps the data keys of all
// credentials that are left with it, and destroys every other version. When it returns nil, no key the backend keeps
// opens a credential that was gone before it began. It may be repeated after any failure, and Open does so. One change
// serves all orders before it.
func (s *Store) ReplaceKey(ctx context.Context, order uint64) error {
	if s.held.Load() {
		return ErrHeld
	}
	return s.replaceKey(ctx, order)
}

func (s *Store) replaceKey(ctx context.Context, order uint64) error {
	if !s.managed {
		return ErrNotManaged
	}
	s.keyChange.Lock()
	defer s.keyChange.Unlock()
	var retired, destroyed uint64
	if err := s.view(func(t *Tx) error {
		retired, destroyed = t.number(keyRetired), t.number(keyDestroyed)
		return nil
	}); err != nil {
		return err
	}
	if destroyed >= order {
		return nil
	}
	// Always a new key, never one an interrupted change left: after a restore that one may open a newer copy of the file.
	next, err := s.kw.Rotate(ctx, keywrap.WorkspaceID(s.keySpace), keywrap.PurposeCredential)
	if err != nil {
		return fmt.Errorf("store: new store key: %w", err)
	}
	if err := s.update(func(t *Tx) error { return t.rewrap(ctx, next) }); err != nil {
		return err
	}
	if err := s.kw.(keywrap.VersionDestroyer).DestroyOthers(ctx, next); err != nil { // checked by Open
		return fmt.Errorf("store: destroy the old store key: %w", err)
	}
	return s.update(func(t *Tx) error { return t.putNumber(keyDestroyed, retired) })
}

// rewrap wraps the data key of every credential with next, which becomes the store key.
func (t *Tx) rewrap(ctx context.Context, next keywrap.KeyRef) error {
	kref, err := aead.MarshalKeyRef(next)
	if err != nil {
		return err
	}
	b := t.tx.Bucket(bucketCreds)
	var rows []credRow
	if err := b.ForEach(func(k, _ []byte) error {
		con, slot, _ := strings.Cut(string(k), "\x00")
		r, _, err := t.credRow(con, slot)
		rows = append(rows, r)
		return err
	}); err != nil {
		return err
	}
	for _, r := range rows {
		ref, err := aead.ParseKeyRef(r.KRef)
		if err != nil {
			return fmt.Errorf("%w: key reference", ErrCorrupt)
		}
		sealed, err := aead.Rewrap(ctx, t.s.kw, aead.Sealed{Ciphertext: r.CT, Wrapped: keywrap.WrappedKey{Ref: ref, Ciphertext: r.WDEK}},
			t.s.aad(r.Con, r.Slot, r.Kind, r.Version), next)
		if errors.Is(err, keywrap.ErrNotFound) || errors.Is(err, keywrap.ErrUnwrap) {
			// Lost already: the store or the keyring came from another backup. It mustn't stop a destruction.
			continue
		}
		if err != nil {
			return fmt.Errorf("store: wrap a credential with the new store key: %w", err)
		}
		r.KRef, r.WDEK = kref, sealed.Wrapped.Ciphertext
		v, err := dcbor.Marshal(r)
		if err != nil {
			return err
		}
		if err := b.Put(credKey(r.Con, r.Slot), v); err != nil {
			return err
		}
	}
	return t.putStoreKey(ctx, next)
}

// openManaged finishes Open for a pool's store. It changes no key before it knows that the store's keys are its own.
func (s *Store) openManaged(ctx context.Context) error {
	var space, kref string
	if err := s.view(func(t *Tx) error {
		m := t.tx.Bucket(bucketMeta)
		space, kref = string(m.Get(keyKeySpace)), string(m.Get(keyStoreKey))
		return nil
	}); err != nil {
		return err
	}
	if !validKeySpace(space) || s.enrolment != nil && s.enrolment.KeySpace != space {
		return fmt.Errorf("%w: key space", ErrCorrupt)
	}
	if kref != "" {
		ref, err := aead.ParseKeyRef(kref)
		if err != nil || ref.Workspace != keywrap.WorkspaceID(space) || ref.Purpose != keywrap.PurposeCredential {
			return fmt.Errorf("%w: the store key isn't this store's own", ErrCorrupt)
		}
	}
	if _, used := openKeySpaces.LoadOrStore(space, true); used {
		return fmt.Errorf("%w: a copy of this store is open", ErrLocked)
	}
	s.keySpace = space
	if s.held.Load() {
		return nil // CatchUp does the rest
	}
	if err := s.ensureKey(ctx); err != nil {
		openKeySpaces.Delete(space)
		return err
	}
	// A failure isn't the caller's: the other credentials work, and whoever waits for a confirmation orders again.
	_ = s.DestroyRetired(ctx)
	return nil
}

// ensureKey gives a new store its first key.
func (s *Store) ensureKey(ctx context.Context) error {
	kref, err := s.presentKey()
	if err != nil || kref != "" {
		return err
	}
	ref, err := s.kekRef(ctx)
	if err != nil {
		return err
	}
	return s.update(func(t *Tx) error { return t.putStoreKey(ctx, ref) })
}

// replaceLostKey makes a new store key when the backend doesn't have the present one: the store or the backend came from
// another backup. Without it the store could take no sign-in any more. What the lost key wrapped is lost already. A
// sign-in or renewal that needs the key calls it; opening doesn't, so that a store opened with the wrong backend by
// mistake changes nothing there, unless a destruction was still open.
func (s *Store) replaceLostKey(ctx context.Context) error {
	ref, err := s.storeKey(ctx)
	if err != nil {
		return err
	}
	if _, err := s.kw.Wrap(ctx, ref, make([]byte, 32), []byte("probe")); !errors.Is(err, keywrap.ErrNotFound) {
		return err
	}
	var order uint64
	if err := s.update(func(t *Tx) error { order, err = t.retire(); return err }); err != nil {
		return err
	}
	return s.ReplaceKey(ctx, order)
}

// DestructionPending reports whether a credential went whose key isn't destroyed yet.
func (t *Tx) DestructionPending() bool { return t.number(keyRetired) > t.number(keyDestroyed) }

// DestroyRetired replaces the store key if a credential went since the last time: one that was replaced or deleted, or
// whose order didn't end.
func (s *Store) DestroyRetired(ctx context.Context) error {
	var retired uint64
	if err := s.view(func(t *Tx) error { retired = t.number(keyRetired); return nil }); err != nil {
		return err
	}
	return s.ReplaceKey(ctx, retired)
}

// storeKey returns the key new credentials are wrapped with. A pool's store names it itself: the backend's newest may
// belong to a change that didn't end.
func (s *Store) storeKey(ctx context.Context) (keywrap.KeyRef, error) {
	if !s.managed {
		return s.kekRef(ctx)
	}
	var kref string
	if err := s.view(func(t *Tx) error { kref = string(t.tx.Bucket(bucketMeta).Get(keyStoreKey)); return nil }); err != nil {
		return keywrap.KeyRef{}, err
	}
	ref, err := aead.ParseKeyRef(kref)
	if err != nil {
		return keywrap.KeyRef{}, fmt.Errorf("%w: store key reference", ErrCorrupt)
	}
	return ref, nil
}
