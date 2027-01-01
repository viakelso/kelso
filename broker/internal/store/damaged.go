package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
)

// This file finds a pool's store whose numbers, retirements or key reference are damaged. What the store tells the gateway
// and which keys it destroys depend on them, and a value that is missing or too low would look like an ordinary one. So a
// new file writes all of them, and nothing is taken as new or as zero because it is missing.

var counters = [][]byte{keyGiven, keyRetired, keyReplaced, keyDestroyed}

// start writes what a new file has instead of a key and numbers.
func (t *Tx) start() error {
	for _, k := range counters {
		if err := t.putNumber(k, 0); err != nil {
			return err
		}
	}
	if err := t.tx.Bucket(bucketMeta).Put(keyNew, []byte{1}); err != nil {
		return err
	}
	return t.putSum()
}

// isNew reports whether the store never had a key.
func (t *Tx) isNew() bool { return t.tx.Bucket(bucketMeta).Get(keyNew) != nil }

// sum is the checksum of the numbers, the key's reference and check value, the plan of a key change, the slots' rows and the
// withdrawn consents. It finds damage, not somebody who can write the file.
func (t *Tx) sum() []byte {
	h := sha256.New()
	add := func(v []byte) {
		n := uint64(len(v)) + 1
		if v == nil {
			n = 0
		}
		h.Write(binary.BigEndian.AppendUint64(nil, n))
		h.Write(v)
	}
	m := t.tx.Bucket(bucketMeta)
	for _, k := range append(counters[:len(counters):len(counters)], keyNew, keyStoreKey, keyKeyCheck, keyNextKey, keyStrangers) {
		add(m.Get(k))
	}
	_ = t.tx.Bucket(bucketGenerations).ForEach(func(k, v []byte) error { // fails only with its function
		add(k)
		add(v)
		return nil
	})
	// Nothing is added for a store without any, so one from before there were consents keeps its checksum, and one that lost
	// them, or their bucket, doesn't have it.
	marked := false
	_ = t.tx.Bucket(bucketConsents).ForEach(func(k, v []byte) error {
		if !marked {
			add(bucketConsents)
			marked = true
		}
		add(k)
		add(v)
		return nil
	})
	if ending := m.Get(keyEnding); ending != nil {
		add(keyEnding)
		add(ending)
	}
	for _, name := range [][]byte{bucketStaging, bucketStageOutcomes, bucketMCPContinuations} {
		if b := t.tx.Bucket(name); b != nil {
			marked := false
			_ = b.ForEach(func(k, v []byte) error {
				if !marked {
					add(name)
					marked = true
				}
				add(k)
				add(v)
				return nil
			})
		}
	}
	return h.Sum(nil)
}

func (t *Tx) putSum() error { return t.tx.Bucket(bucketMeta).Put(keySum, t.sum()) }

var errChecksum = fmt.Errorf("%w: the checksum of the store's numbers and key", ErrCorrupt)

// errRow is ErrCorrupt for one credential's row. It stops every key change, but a store in use stays in use, so that its
// host can remove the row.
var errRow = fmt.Errorf("%w: a credential's row", ErrCorrupt)

// damagedRow is errRow with the names that RemoveDamaged needs. They are quoted: the row's key may be what is damaged.
func damagedRow(con, slot, why string) error {
	return fmt.Errorf("%w: connection %q, slot %q: %s", errRow, con, slot, why)
}

// Contents is what Look finds in the file of an enrolled store.
type Contents uint8

const (
	Nothing Contents = iota + 1 // there is no file, or one that a crash left before anything was in it
	Unused                      // the store never had its first key, so nothing was ever stored with it
	Used
)

// Look reads the file of an enrolled store that nothing has open. ErrCorrupt means that it is no whole store: one of its pages is
// missing or isn't what it should be, which would end the process if Open met it. Any other error says nothing about the file.
func Look(path string) (c Contents, err error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) || err == nil && fi.Size() == 0 {
		return Nothing, nil
	}
	if err != nil {
		return 0, err
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: tryLock, ReadOnly: true, OpenFile: openPrivate})
	if err != nil {
		var file *os.PathError
		var system syscall.Errno
		switch {
		case errors.Is(err, bolterrors.ErrTimeout):
			return 0, ErrLocked
		case errors.Is(err, ErrInsecureFile), errors.As(err, &file), errors.As(err, &system):
			return 0, fmt.Errorf("store: open state file: %w", err)
		}
		return 0, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	defer func() {
		if r := recover(); r != nil { // the database's way to say that a page isn't what it should be
			c, err = 0, fmt.Errorf("%w: %v", ErrCorrupt, r)
		}
		if closed := db.Close(); closed != nil {
			c, err = 0, errors.Join(err, closed)
		}
	}()
	err = db.View(func(tx *bolt.Tx) error {
		if tx.Size() > fi.Size() { // reading a page beyond the end is a fault that nothing can recover from
			return fmt.Errorf("%w: the file is cut short", ErrCorrupt)
		}
		if first, _ := tx.Cursor().First(); first == nil {
			c = Nothing
			return nil
		}
		if err := complete(tx); err != nil {
			return err
		}
		if tx.Bucket(bucketConsents) == nil { // opening makes it for an older file, and a new one has it
			return fmt.Errorf("%w: no %s", ErrCorrupt, bucketConsents)
		}
		t := &Tx{tx: tx}
		if !t.isNew() {
			c = Used
			return nil
		}
		c = Unused
		return t.check() // or it only looks like a new one
	})
	if err != nil {
		return 0, err
	}
	return c, nil
}

// complete refuses a file that lost a part which Open would otherwise make anew.
func complete(tx *bolt.Tx) error {
	if m := tx.Bucket(bucketMeta); m != nil && bytes.Equal(m.Get([]byte("format")), []byte{FormatVersion}) {
		return nil // an ordinary store, which init refuses as one
	}
	for _, b := range [][]byte{bucketMeta, bucketRecords, bucketIDs, bucketCreds, bucketGenerations} {
		if tx.Bucket(b) == nil {
			return fmt.Errorf("%w: no %s", ErrCorrupt, b)
		}
	}
	for _, k := range []string{"format", "workspace", "group"} {
		if tx.Bucket(bucketMeta).Get([]byte(k)) == nil {
			return fmt.Errorf("%w: no %s", ErrCorrupt, k)
		}
	}
	return nil
}

// check returns ErrCorrupt, with the reason, unless all that a pool's store says about its sign-ins and its key is there,
// has its form and agrees.
func (t *Tx) check() error {
	bad := func(what string) error { return fmt.Errorf("%w: %s", ErrCorrupt, what) }
	m := t.tx.Bucket(bucketMeta)
	for _, k := range counters {
		if len(m.Get(k)) != 8 || t.number(k) > MaxGeneration {
			return bad("the number " + string(k))
		}
	}
	given, retired, replaced, destroyed := t.number(keyGiven), t.number(keyRetired), t.number(keyReplaced), t.number(keyDestroyed)
	if destroyed > replaced || replaced > retired {
		return bad("more destroyed than retired")
	}
	if v := m.Get(keyStrangers); v != nil && len(v) != sha256.Size {
		return bad("the orders for unknown connections")
	}
	plan, planned := t.plan()
	if !planned && m.Get(keyNextKey) != nil || planned && (plan.Version == 0 || plan.Retired > retired) {
		return bad("the plan of a key change")
	}
	if t.isNew() {
		if m.Get(keyStoreKey) != nil || m.Get(keyKeyCheck) != nil || replaced != 0 {
			return bad("a new store with a key")
		}
		for _, b := range [][]byte{bucketCreds, bucketGenerations, bucketRecords, bucketIDs, bucketConsents} {
			if k, _ := t.tx.Bucket(b).Cursor().First(); k != nil {
				return bad("a new store with " + string(b))
			}
		}
	} else if ref, err := t.s.ownKey(string(m.Get(keyStoreKey))); err != nil {
		return err
	} else if planned && (!plan.Apart && plan.Version != uint64(ref.Version)+1 || plan.Retired <= replaced) {
		return bad("the plan of a key change that ended, or that doesn't follow on the store key")
	} else if len(m.Get(keyKeyCheck)) == 0 {
		return bad("no check value of the store key")
	}
	if err := t.tx.Bucket(bucketGenerations).ForEach(func(k, _ []byte) error {
		con, slot, ok := strings.Cut(string(k), "\x00")
		if !ok {
			return bad("generation row")
		}
		r, err := t.slotRow(con, slot)
		if err != nil {
			return err
		}
		if r.Newest > given || r.StagedNewest > given || r.Retired > given {
			return bad("the highest number is lower than a sign-in's")
		}
		if r.Newest == 0 && r.Retired == 0 && r.StagedNewest == 0 || slot == otherSlots && r.Newest != 0 {
			return bad("generation row")
		}
		return nil
	}); err != nil {
		return err
	}
	if err := t.checkConsents(given); err != nil {
		return err
	}
	// Before the credentials: one that doesn't agree with a damaged slot would look like a damaged row alone (errRow).
	if !bytes.Equal(m.Get(keySum), t.sum()) {
		return errChecksum
	}
	return t.eachCredential(func(_ credRow, err error) error { return err })
}

// eachCredential calls fn with every credential and what checkRow says about it.
func (t *Tx) eachCredential(fn func(credRow, error) error) error {
	return t.tx.Bucket(bucketCreds).ForEach(func(k, _ []byte) error {
		con, slot, _ := strings.Cut(string(k), "\x00")
		r, _, err := t.credRow(con, slot)
		if err != nil {
			return fn(r, damagedRow(con, slot, "it can't be read"))
		}
		return fn(r, t.checkRow(r))
	})
}

// checkRow returns errRow unless a credential of a pool's store is its slot's newest sign-in, isn't retired and names a key
// of this store.
func (t *Tx) checkRow(c credRow) error {
	r, err := t.slotRow(c.Con, c.Slot)
	if err != nil {
		return err
	}
	if c.Gen == 0 || c.Gen != r.Newest || c.Gen <= r.Retired {
		return damagedRow(c.Con, c.Slot, "it isn't the sign-in that its slot names")
	}
	if _, err := t.s.ownKey(c.KRef); err != nil {
		return damagedRow(c.Con, c.Slot, "its key isn't this store's own")
	}
	return nil
}

// RemoveDamaged removes one damaged credential, also from a held store, where nothing else can: CatchUp changes no key beside
// it. The change is left to CatchUp. ErrInvalid if the credential isn't damaged, ErrNotFound if there is none.
func (s *Store) RemoveDamaged(con, slot string) error {
	if !s.managed {
		return ErrNotManaged
	}
	return s.update(func(t *Tx) error {
		if err := t.check(); err != nil && !errors.Is(err, errRow) {
			return err
		}
		r, ok, err := t.credRow(con, slot)
		if err == nil && !ok {
			return ErrNotFound
		}
		if err == nil && t.checkRow(r) == nil {
			return fmt.Errorf("%w: the credential isn't damaged", ErrInvalid)
		}
		_, err = t.DeleteCredential(con, slot)
		return err
	})
}

// ownKey parses the reference of a key that must be one of this pool store's.
func (s *Store) ownKey(kref string) (keywrap.KeyRef, error) {
	ref, err := aead.ParseKeyRef(kref)
	if err != nil || ref.Purpose != keywrap.PurposeCredential || ref.Workspace != keywrap.WorkspaceID(s.keySpace) {
		return keywrap.KeyRef{}, fmt.Errorf("%w: the store key isn't this store's own", ErrCorrupt)
	}
	return ref, nil
}
