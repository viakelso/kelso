package store

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// Credential kinds, bound into the AAD. A ciphertext stored under one kind does not open as another.
const (
	KindToken  = "token"  // a pasted token or API key (credential.put, `credential set`)
	KindOAuth2 = "oauth2" // OAuth tokens from the broker's own exchange or refresh
	KindApp    = "app"    // the OAuth app's client secret (slot "app", local operator only)
)

// MaxSecretBytes bounds a stored secret. Larger secrets are refused, never truncated.
const MaxSecretBytes = 64 << 10

// Credential is one credential version in plaintext. Only the broker process holds these values; they are never
// logged, serialised to the gateway or kept beyond the call that needs them.
type Credential struct {
	Connection string
	Slot       string
	Kind       string
	Version    uint32 // 1 for the first version; set by the store
	Secret     []byte
	ExpiresAt  time.Time // zero if the secret doesn't expire
	Scopes     []string  // scopes granted (OAuth): nil when not known, empty when none (brokerlocal.ScopesOf)
	ClientID   string    // slot "app": the OAuth client id (not secret)
	Local      bool      // set by the local operator on the broker host, not over the tunnel
	// Fingerprint identifies this stored credential (CredentialMeta.Fingerprint); set by the store.
	Fingerprint [32]byte
	Revision    int64 // CredentialMeta.Revision; set by the store
}

// Meta returns the credential's metadata without the secret.
func (c Credential) Meta() CredentialMeta {
	return CredentialMeta{Connection: c.Connection, Slot: c.Slot, Kind: c.Kind, Version: c.Version,
		ExpiresAt: c.ExpiresAt, Scopes: slices.Clone(c.Scopes), ClientID: c.ClientID, Local: c.Local,
		Fingerprint: c.Fingerprint, Revision: c.Revision}
}

// String never prints the secret.
func (c Credential) String() string {
	return fmt.Sprintf("credential{%s/%s %s v%d}", c.Connection, c.Slot, c.Kind, c.Version)
}

// GoString never prints the secret.
func (c Credential) GoString() string { return c.String() }

// CredentialMeta is what may be shown about a credential: never the secret.
type CredentialMeta struct {
	Connection string
	Slot       string
	Kind       string
	Version    uint32
	ExpiresAt  time.Time
	Scopes     []string
	ClientID   string
	StoredAt   time.Time
	Local      bool // set on the broker host (06 OAuth apps: a host-set app is not replaceable over the tunnel)
	// Fingerprint is SHA-256 of the stored ciphertext: it changes on every write (each seal draws a fresh nonce),
	// even when Version repeats because the slot was deleted and set again. It reveals nothing of the secret.
	Fingerprint [32]byte
	// Revision orders the credentials of this store: a later one has a higher revision, also in the same millisecond, after
	// a slot was deleted and set again, and after the clock went back. It starts from the clock, so that a store restored
	// from a backup goes on above what it told the gateway before. 0 for a row stored without one.
	Revision int64
}

// credRow is a stored credential version (dCBOR).
type credRow struct {
	V        uint     `cbor:"v"`
	Con      string   `cbor:"con"`
	Slot     string   `cbor:"slot"`
	Kind     string   `cbor:"kind"`
	Version  uint32   `cbor:"version"`
	KRef     string   `cbor:"kref"`
	WDEK     []byte   `cbor:"wdek"`
	CT       []byte   `cbor:"ct"`
	Exp      int64    `cbor:"exp"` // unix seconds, 0 if none
	Scopes   []string `cbor:"scopes"`
	NoScopes bool     `cbor:"no_scopes,omitempty"`
	ClientID string   `cbor:"client_id"`
	At       int64    `cbor:"at"` // unix ms
	Local    bool     `cbor:"local,omitempty"`
	Rev      int64    `cbor:"rev,omitempty"`
}

func (r credRow) meta() CredentialMeta {
	m := CredentialMeta{Connection: r.Con, Slot: r.Slot, Kind: r.Kind, Version: r.Version,
		Scopes: brokerlocal.ScopesOf(r.Scopes, r.NoScopes), ClientID: r.ClientID, StoredAt: time.UnixMilli(r.At).UTC(), Local: r.Local,
		Fingerprint: sha256.Sum256(r.CT), Revision: r.Rev}
	if r.Exp != 0 {
		m.ExpiresAt = time.Unix(r.Exp, 0).UTC()
	}
	return m
}

// payload is what is encrypted: the secret together with the metadata the broker acts on, so that expiry, scopes
// and the client id are authenticated too. The row keeps plain copies only for listing without decrypting.
type payload struct {
	Secret   []byte   `cbor:"secret"`
	Exp      int64    `cbor:"exp"`
	Scopes   []string `cbor:"scopes"`
	NoScopes bool     `cbor:"no_scopes,omitempty"`
	ClientID string   `cbor:"client_id"`
}

// SealedCredential is a credential version encrypted for the store, ready for Tx.PutCredential.
type SealedCredential struct {
	row credRow
}

// Version returns the version the credential was sealed as.
func (sc *SealedCredential) Version() uint32 { return sc.row.Version }

// Revision returns the credential's revision once Tx.PutCredential has stored it.
func (sc *SealedCredential) Revision() int64 { return sc.row.Rev }

func credKey(con, slot string) []byte { return []byte(con + "\x00" + slot) }

func validCredential(c Credential) error {
	switch {
	case c.Connection == "" || c.Slot == "" || strings.ContainsRune(c.Connection+c.Slot, 0):
		return fmt.Errorf("%w: connection and slot", ErrInvalid)
	case c.Kind != KindToken && c.Kind != KindOAuth2 && c.Kind != KindApp:
		return fmt.Errorf("%w: credential kind", ErrInvalid)
	case len(c.Secret) == 0 || len(c.Secret) > MaxSecretBytes:
		return fmt.Errorf("%w: secret size", ErrInvalid)
	}
	return nil
}

func (s *Store) aad(con, slot, kind string, version uint32) []byte {
	return aead.CredentialAAD(s.workspace, s.group, con, slot, kind, version)
}

// Seal encrypts c as version of its connection and slot under the current credential KEK. It touches no stored
// state; Tx.PutCredential stores the result.
func (s *Store) Seal(ctx context.Context, c Credential, version uint32) (*SealedCredential, error) {
	if s.closed.Load() {
		return nil, ErrClosed
	}
	if err := validCredential(c); err != nil {
		return nil, err
	}
	if version == 0 {
		return nil, fmt.Errorf("%w: version 0", ErrInvalid)
	}
	ref, err := s.kekRef(ctx)
	if err != nil {
		return nil, err
	}
	var exp int64
	if !c.ExpiresAt.IsZero() {
		exp = c.ExpiresAt.Unix()
	}
	pt, err := dcbor.Marshal(payload{Secret: c.Secret, Exp: exp, Scopes: c.Scopes, NoScopes: brokerlocal.NoScopes(c.Scopes),
		ClientID: c.ClientID})
	if err != nil {
		return nil, err
	}
	sealed, err := aead.Seal(ctx, s.kw, ref, pt, s.aad(c.Connection, c.Slot, c.Kind, version))
	clear(pt)
	if err != nil {
		return nil, fmt.Errorf("store: seal credential: %w", err)
	}
	kref, err := aead.MarshalKeyRef(sealed.Wrapped.Ref)
	if err != nil {
		return nil, err
	}
	row := credRow{V: 1, Con: c.Connection, Slot: c.Slot, Kind: c.Kind, Version: version, KRef: kref,
		WDEK: sealed.Wrapped.Ciphertext, CT: sealed.Ciphertext, Scopes: slices.Clone(c.Scopes), NoScopes: brokerlocal.NoScopes(c.Scopes),
		ClientID: c.ClientID, Exp: exp, At: s.now().UnixMilli(), Local: c.Local}
	return &SealedCredential{row: row}, nil
}

func (t *Tx) credRow(con, slot string) (credRow, bool, error) {
	v := t.tx.Bucket(bucketCreds).Get(credKey(con, slot))
	if v == nil {
		return credRow{}, false, nil
	}
	var r credRow
	if err := dcbor.Unmarshal(v, &r); err != nil || r.V != 1 || r.Con != con || r.Slot != slot {
		return credRow{}, false, fmt.Errorf("%w: credential row", ErrCorrupt)
	}
	return r, true, nil
}

// CredentialMeta returns the metadata of the current credential in a slot.
func (t *Tx) CredentialMeta(con, slot string) (CredentialMeta, bool, error) {
	r, ok, err := t.credRow(con, slot)
	if err != nil || !ok {
		return CredentialMeta{}, ok, err
	}
	return r.meta(), true, nil
}

// Credentials returns the metadata of every credential of a connection, sorted by slot. Corrupt rows are skipped
// here; Credential reports them.
func (t *Tx) Credentials(con string) []CredentialMeta {
	p := []byte(con + "\x00")
	var out []CredentialMeta
	c := t.tx.Bucket(bucketCreds).Cursor()
	for k, _ := c.Seek(p); k != nil && strings.HasPrefix(string(k), string(p)); k, _ = c.Next() {
		if r, ok, err := t.credRow(con, string(k[len(p):])); err == nil && ok {
			out = append(out, r.meta())
		}
	}
	return out
}

// PutCredential stores a sealed credential if the slot's current version is expect (0: the slot is empty). It
// returns ErrVersionConflict otherwise, so two writers that read the same version can't both commit.
func (t *Tx) PutCredential(sc *SealedCredential, expect uint32) error {
	if sc == nil {
		return fmt.Errorf("%w: nil credential", ErrInvalid)
	}
	cur, ok, err := t.credRow(sc.row.Con, sc.row.Slot)
	if err != nil {
		return err
	}
	var have uint32
	if ok {
		have = cur.Version
	}
	if have != expect || sc.row.Version != expect+1 {
		return ErrVersionConflict
	}
	creds := t.tx.Bucket(bucketCreds)
	rev := max(creds.Sequence()+1, uint64(max(sc.row.At, 0))) //nolint:gosec // G115: not negative
	if err := creds.SetSequence(rev); err != nil {
		return err
	}
	sc.row.Rev = int64(rev) //nolint:gosec // G115: a clock in ms or a count from it
	b, err := dcbor.Marshal(sc.row)
	if err != nil {
		return err
	}
	return creds.Put(credKey(sc.row.Con, sc.row.Slot), b)
}

// DeleteCredential destroys the credential in a slot. It reports whether one existed.
func (t *Tx) DeleteCredential(con, slot string) (bool, error) {
	b := t.tx.Bucket(bucketCreds)
	k := credKey(con, slot)
	if b.Get(k) == nil {
		return false, nil
	}
	return true, b.Delete(k)
}

// Credential opens the current credential of a slot. ErrNotFound if the slot is empty; ErrCorrupt if the row
// doesn't open (moved, tampered, or wrapped under a key the backend no longer has).
func (s *Store) Credential(ctx context.Context, con, slot string) (Credential, error) {
	var row credRow
	err := s.View(func(t *Tx) error {
		r, ok, err := t.credRow(con, slot)
		if err != nil {
			return err
		}
		if !ok {
			return ErrNotFound
		}
		row = r
		return nil
	})
	if err != nil {
		return Credential{}, err
	}
	return s.open(ctx, row)
}

func (s *Store) open(ctx context.Context, r credRow) (Credential, error) {
	ref, err := aead.ParseKeyRef(r.KRef)
	if err != nil {
		return Credential{}, fmt.Errorf("%w: key reference", ErrCorrupt)
	}
	sealed := aead.Sealed{Ciphertext: r.CT}
	sealed.Wrapped.Ref = ref
	sealed.Wrapped.Ciphertext = r.WDEK
	pt, err := aead.Open(ctx, s.kw, sealed, s.aad(r.Con, r.Slot, r.Kind, r.Version))
	if err != nil {
		return Credential{}, fmt.Errorf("%w: credential", ErrCorrupt)
	}
	var p payload
	err = dcbor.Unmarshal(pt, &p)
	clear(pt)
	if err != nil || len(p.Secret) == 0 {
		return Credential{}, fmt.Errorf("%w: credential payload", ErrCorrupt)
	}
	c := Credential{Connection: r.Con, Slot: r.Slot, Kind: r.Kind, Version: r.Version, Secret: p.Secret,
		Scopes: brokerlocal.ScopesOf(p.Scopes, p.NoScopes), ClientID: p.ClientID, Local: r.Local,
		Fingerprint: sha256.Sum256(r.CT), Revision: r.Rev}
	if p.Exp != 0 {
		c.ExpiresAt = time.Unix(p.Exp, 0).UTC()
	}
	return c, nil
}

// CommitRotated stores c as the next version after expect, then reads it back and opens it, and returns what was
// read back. The caller uses only the returned value: a rotated, single-use refresh token is committed before it
// is ever used, so a crash or a failed write can't lose it after the provider has invalidated the old one (06
// Putting a credential in, Refresh). If another writer committed first, it returns ErrVersionConflict and the
// stored credential is unchanged.
func (s *Store) CommitRotated(ctx context.Context, c Credential, expect uint32) (Credential, error) {
	return s.commit(ctx, c, expect, nil)
}

// CommitRenewed is CommitRotated for tokens renewed from the stored credential with version expect and fingerprint
// of. The version alone doesn't identify it: a slot emptied and filled again meanwhile counts from 1 again, and the
// renewed tokens would replace a credential they have nothing to do with.
func (s *Store) CommitRenewed(ctx context.Context, c Credential, expect uint32, of [32]byte) (Credential, error) {
	return s.commit(ctx, c, expect, &of)
}

func (s *Store) commit(ctx context.Context, c Credential, expect uint32, of *[32]byte) (Credential, error) {
	sc, err := s.Seal(ctx, c, expect+1)
	if err != nil {
		return Credential{}, err
	}
	if err := s.Update(func(t *Tx) error {
		if of != nil {
			if m, ok, err := t.CredentialMeta(c.Connection, c.Slot); err != nil {
				return err
			} else if !ok || m.Fingerprint != *of {
				return ErrVersionConflict
			}
		}
		return t.PutCredential(sc, expect)
	}); err != nil {
		return Credential{}, err
	}
	got, err := s.Credential(ctx, c.Connection, c.Slot)
	if err != nil {
		return Credential{}, err
	}
	if got.Version != expect+1 || subtle.ConstantTimeCompare(got.Secret, c.Secret) != 1 {
		return Credential{}, errors.Join(ErrVersionConflict, errors.New("store: read-back differs from the committed credential"))
	}
	return got, nil
}
