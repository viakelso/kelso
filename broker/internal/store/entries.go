package store

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/grant/dcbor"
)

// This file remembers which sealed entries of a credential came over the tunnel. A seal says for which slot an entry is, not
// for which change, so without this whoever relays them could send an old one again: over a newer credential, or as a new
// consent after a withdrawal.

var bucketEntries = []byte("entries")

// ErrEntryUsed refuses a sealed entry that came before with another change, or that is older than the slot's credential.
var ErrEntryUsed = errors.New("store: the sealed entry was used before")

// ErrEntryEnded refuses a sealed entry whose number is no longer good.
var ErrEntryEnded = errors.New("store: the sealed entry's number has ended")

// An entry with a number needs its row only for a repeated request whose credential was stored: without the row it is refused
// for its number, which was good once. So the row goes after a while, or when the slot has got many newer ones.
const (
	entryKept    = 24 * time.Hour
	entriesInAll = 64 // per slot
)

// Numbered says how an entry with a number stands when it comes.
type Numbered struct {
	Open bool  // the number is good, and no entry came with it yet
	Was  int64 // CredentialMeta.Revision of the slot's credential when the number was given, 0 for none
	// LetIn says that this entry came with it in time, as the same change, and may still be stored. That is never read from
	// the store, because a row outlives a restart and comes back with a backup.
	LetIn bool
}

// EntryID names a sealed entry. Sealing is random, so it tells nothing about the secret.
type EntryID [sha256.Size]byte

// NewEntryID names the sealed bytes.
func NewEntryID(sealed []byte) EntryID { return sha256.Sum256(sealed) }

// entryRow is one sealed entry (dCBOR).
type entryRow struct {
	V      uint   `cbor:"v"`
	Change string `cbor:"change"`
	Number uint64 `cbor:"n"`            // as a consent (NewConsent), given when it first came
	Before int64  `cbor:"was"`          // CredentialMeta.Revision of the slot's credential then, 0 for none, neverAgain
	Stored int64  `cbor:"rev"`          // of the credential it became, 0 until then
	At     int64  `cbor:"at,omitempty"` // when it first came (unix seconds), for one with a number: such a row may go
}

// neverAgain in entryRow.Before is no revision. An empty slot always has 0, so without it an entry that came while the slot was
// empty could still fill it after somebody deleted what came later.
const neverAgain = -1

// Entry is what is known of a sealed entry that may be used.
type Entry struct {
	Number uint64
	Stored bool // it is the slot's credential already: a repeated request, whose answer was lost
}

func entryKey(con, slot string, id EntryID) []byte {
	return append([]byte(con+"\x00"+slot+"\x00"), id[:]...)
}

func (t *Tx) entryRow(con, slot string, id EntryID) (entryRow, bool, error) {
	v := t.tx.Bucket(bucketEntries).Get(entryKey(con, slot, id))
	if v == nil {
		return entryRow{}, false, nil
	}
	var r entryRow
	if err := dcbor.Unmarshal(v, &r); err != nil || r.V != 1 {
		return entryRow{}, false, fmt.Errorf("%w: entry row", ErrCorrupt)
	}
	return r, true, nil
}

func (t *Tx) putEntryRow(con, slot string, id EntryID, r entryRow) error {
	b, err := dcbor.Marshal(r)
	if err != nil {
		return err
	}
	return t.tx.Bucket(bucketEntries).Put(entryKey(con, slot, id), b)
}

// TakeEntry notes a sealed entry when it comes, before anything is done with it, so that it can't come again as another one
// however this one ends. The same change may come again, as it does with its grant, and is then the same act: it keeps its
// number, and is refused once the slot has got another credential or a newer entry. One with a number that isn't stored yet
// goes on only while it is let in. by is nil for an entry without a broker's
// number. A pool's store takes no entries.
func (s *Store) TakeEntry(con, slot, change string, id EntryID, by *Numbered) (Entry, error) {
	if s.managed || con == "" || slot == "" || change == "" || strings.ContainsRune(con+slot, 0) {
		return Entry{}, fmt.Errorf("%w: entry", ErrInvalid)
	}
	var e Entry
	err := s.Update(func(t *Tx) error {
		m, _, err := t.CredentialMeta(con, slot)
		if err != nil {
			return err
		}
		if err := t.dropOldEntries(con, slot); err != nil {
			return err
		}
		r, ok, err := t.entryRow(con, slot, id)
		switch {
		case err != nil:
			return err
		case !ok && by != nil && (!by.Open || by.Was != m.Revision):
			return ErrEntryEnded
		case ok:
			newer, err := t.newerEntry(con, slot, r.Number)
			if err != nil {
				return err
			}
			e = Entry{Number: r.Number, Stored: r.Stored != 0}
			there := r.Before
			if e.Stored {
				there = r.Stored
			}
			if r.Change != change || m.Revision != there || newer {
				return ErrEntryUsed
			}
			if by != nil && !by.LetIn && !e.Stored {
				return ErrEntryEnded
			}
			return nil
		}
		n := t.number(keyConsent) + 1
		if n > MaxGeneration {
			return fmt.Errorf("%w: no consent number left", ErrInvalid)
		}
		if err := t.putConsentCount(n); err != nil {
			return err
		}
		e = Entry{Number: n}
		r = entryRow{V: 1, Change: change, Number: n, Before: m.Revision}
		if by != nil {
			r.At = s.now().Unix()
		}
		return t.putEntryRow(con, slot, id, r)
	})
	return e, err
}

// dropOldEntries deletes the rows of a slot that nothing needs any more. Those of entries without a number stay.
func (t *Tx) dropOldEntries(con, slot string) error {
	type row struct {
		key []byte
		entryRow
	}
	var numbered []row // first, because deleting moves the cursor
	p := con + "\x00" + slot + "\x00"
	cur := t.tx.Bucket(bucketEntries).Cursor()
	for k, _ := cur.Seek([]byte(p)); k != nil && strings.HasPrefix(string(k), p); k, _ = cur.Next() {
		r, _, err := t.entryRow(con, slot, EntryID(k[len(p):]))
		if err != nil {
			return err
		}
		if r.At != 0 {
			numbered = append(numbered, row{slices.Clone(k), r})
		}
	}
	slices.SortFunc(numbered, func(a, b row) int { return cmp.Compare(b.Number, a.Number) })
	before := t.s.now().Add(-entryKept).Unix()
	for i, r := range numbered {
		if i < entriesInAll-1 && r.At > before { // leaves room for the one that comes
			continue
		}
		if err := t.tx.Bucket(bucketEntries).Delete(r.key); err != nil {
			return err
		}
	}
	return nil
}

// newerEntry reports whether an entry came for the slot after number n.
func (t *Tx) newerEntry(con, slot string, n uint64) (bool, error) {
	p := con + "\x00" + slot + "\x00"
	cur := t.tx.Bucket(bucketEntries).Cursor()
	for k, _ := cur.Seek([]byte(p)); k != nil && strings.HasPrefix(string(k), p); k, _ = cur.Next() {
		if r, _, err := t.entryRow(con, slot, EntryID(k[len(p):])); err != nil || r.Number > n {
			return true, err
		}
	}
	return false, nil
}

// StoreEntry runs put, which stores the credential of a taken entry, unless the slot has got another one, or a newer entry,
// since it came.
func (t *Tx) StoreEntry(con, slot string, id EntryID, put func() error) error {
	r, ok, err := t.entryRow(con, slot, id)
	if err != nil {
		return err
	}
	m, _, err := t.CredentialMeta(con, slot)
	if err != nil {
		return err
	}
	newer, err := t.newerEntry(con, slot, r.Number)
	if err != nil {
		return err
	}
	if !ok || r.Stored != 0 || m.Revision != r.Before || newer {
		return ErrEntryUsed
	}
	if err := put(); err != nil {
		return err
	}
	if m, _, err = t.CredentialMeta(con, slot); err != nil {
		return err
	}
	r.Stored = m.Revision
	return t.putEntryRow(con, slot, id, r)
}

// endEntries ends the entries of a slot that aren't stored, when its credential is deleted.
func (t *Tx) endEntries(con, slot string) error {
	if t.s.managed {
		return nil
	}
	p := con + "\x00" + slot + "\x00"
	open := map[EntryID]entryRow{} // first, because writing moves the cursor
	cur := t.tx.Bucket(bucketEntries).Cursor()
	for k, _ := cur.Seek([]byte(p)); k != nil && strings.HasPrefix(string(k), p); k, _ = cur.Next() {
		id := EntryID(k[len(p):])
		r, _, err := t.entryRow(con, slot, id)
		if err != nil {
			return err
		}
		if r.Stored == 0 {
			open[id] = r
		}
	}
	for id, r := range open {
		r.Before = neverAgain
		if err := t.putEntryRow(con, slot, id, r); err != nil {
			return err
		}
	}
	return nil
}

// deleteEntries forgets the entries of a connection that is deleted: its id is never used again, so none of them opens.
func (t *Tx) deleteEntries(con string) error {
	if t.s.managed {
		return nil
	}
	var keys [][]byte // first, because deleting moves the cursor
	cur := t.tx.Bucket(bucketEntries).Cursor()
	for k, _ := cur.Seek([]byte(con + "\x00")); k != nil && strings.HasPrefix(string(k), con+"\x00"); k, _ = cur.Next() {
		keys = append(keys, slices.Clone(k))
	}
	for _, k := range keys {
		if err := t.tx.Bucket(bucketEntries).Delete(k); err != nil {
			return err
		}
	}
	return nil
}
