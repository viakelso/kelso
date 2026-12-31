package store

import (
	"context"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
)

// RawCredential returns the stored bytes of a credential row (tests only).
func (t *Tx) RawCredential(con, slot string) []byte {
	return append([]byte(nil), t.tx.Bucket(bucketCreds).Get(credKey(con, slot))...)
}

// PutRawCredential stores raw bytes as a credential row (tests only: moving and tampering).
func (t *Tx) PutRawCredential(con, slot string, raw []byte) error {
	return t.tx.Bucket(bucketCreds).Put(credKey(con, slot), raw)
}

// CutTail removes every entry with seq > after (tests only: an attacker cutting the log's tail).
func CutTail(tx *Tx, l Log, after uint64) error {
	b, err := tx.logBucket(l, false)
	if err != nil || b == nil {
		return err
	}
	var keys [][]byte
	c := b.Cursor()
	for k, _ := c.Seek(seqKey(after + 1)); k != nil; k, _ = c.Next() {
		keys = append(keys, append([]byte(nil), k...))
	}
	for _, k := range keys {
		if err := b.Delete(k); err != nil {
			return err
		}
	}
	return nil
}

// PutEntry overwrites one log entry (tests only: tampering).
func PutEntry(tx *Tx, l Log, seq uint64, v []byte) error {
	b, err := tx.logBucket(l, true)
	if err != nil {
		return err
	}
	return b.Put(seqKey(seq), v)
}

// ForgetOpen lets a test open a copy of a pool's store beside it, as another process would.
func ForgetOpen() { openKeySpaces.Clear() }

// SetKeySpace makes a store name another store's keys (tests only: a file put together from two).
func SetKeySpace(tx *Tx, name keywrap.WorkspaceID) error {
	return tx.tx.Bucket(bucketMeta).Put(keyKeySpace, []byte(name))
}

// Rows counts the rows of a bucket (tests only).
func (s *Store) Rows(bucket string) (n int) {
	_ = s.View(func(t *Tx) error { n = t.tx.Bucket([]byte(bucket)).Stats().KeyN; return nil })
	return n
}

// Size returns the log size the chain rotates by.
func (c *Chain) Size() int64 { return c.size.Load() }

// PutRawLimit stores bytes in place of an account's limit (tests only).
func PutRawLimit(tx *Tx, k AccountKeys, raw []byte) error {
	return tx.tx.Bucket(bucketLimits).Put(k.Workspace[0], raw)
}

// Damage changes the file of a store behind its back (tests only). With agree the checksum is made to fit the change, so
// that only the comparison of the values with each other can notice it.
func (s *Store) Damage(agree bool, fn func(*bolt.Tx) error) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := fn(tx); err != nil || !agree {
			return err
		}
		return (&Tx{tx: tx, s: s}).putSum()
	})
}

// KeyVersions returns the version of the store's key and the one that an open key change planned, 0 for none (tests only).
func (s *Store) KeyVersions() (present, planned uint64) {
	_ = s.view(func(t *Tx) error {
		if ref, err := s.ownKey(string(t.tx.Bucket(bucketMeta).Get(keyStoreKey))); err == nil {
			present = uint64(ref.Version)
		}
		p, _ := t.plan()
		planned = p.Version
		return nil
	})
	return present, planned
}

// PlanIsApart reports whether an open key change says that its version doesn't follow on the store's key (tests only).
func (s *Store) PlanIsApart() (apart bool) {
	_ = s.view(func(t *Tx) error { p, _ := t.plan(); apart = p.Apart; return nil })
	return apart
}

// Opens reports whether the key backend still has the key that wrapped the credential in a raw row (tests only).
func (s *Store) Opens(ctx context.Context, con, slot string, raw []byte) (bool, error) {
	var r credRow
	if err := dcbor.Unmarshal(raw, &r); err != nil {
		return false, err
	}
	ref, err := s.ownKey(r.KRef)
	if err != nil {
		return false, err
	}
	return s.unwraps(ctx, keywrap.WrappedKey{Ref: ref, Ciphertext: r.WDEK}, s.aad(con, slot, r.Kind, r.Version))
}

// OpenAsBefore opens a credential as a broker from before app and consents does (tests only).
func (s *Store) OpenAsBefore(ctx context.Context, con, slot string) error {
	r, err := s.row(con, slot)
	if err != nil {
		return err
	}
	ref, err := aead.ParseKeyRef(r.KRef)
	if err != nil {
		return err
	}
	pt, err := aead.Open(ctx, s.kw, aead.Sealed{Ciphertext: r.CT, Wrapped: keywrap.WrappedKey{Ref: ref, Ciphertext: r.WDEK}},
		s.aad(r.Con, r.Slot, r.Kind, r.Version))
	if err != nil {
		return err
	}
	var before struct {
		Secret   []byte   `cbor:"secret"`
		Exp      int64    `cbor:"exp"`
		Scopes   []string `cbor:"scopes"`
		NoScopes bool     `cbor:"no_scopes,omitempty"`
		ClientID string   `cbor:"client_id"`
		Servers  []string `cbor:"servers,omitempty"`
		Gen      uint64   `cbor:"gen,omitempty"`
	}
	return dcbor.Unmarshal(pt, &before)
}
