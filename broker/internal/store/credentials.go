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
	"viakelso.com/kelso/pkg/keywrap"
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
	Identity   *CredentialIdentity // staged sign-in metadata, encrypted with this credential only
	Connection string
	Slot       string
	Kind       string
	Version    uint32 // 1 for the first version; set by the store
	Secret     Secret
	ExpiresAt  time.Time // zero if the secret doesn't expire
	Scopes     []string  // scopes granted (OAuth): nil when not known, empty when none (brokerlocal.ScopesOf)
	ClientID   string    // slot "app": the OAuth client id (not secret)
	Variant    string    // a sign-in: the manifest's OAuth variant it ran, which a renewal keeps; "" when not recorded
	Local      bool      // set by the local operator on the broker host, not over the tunnel
	// Servers are the origins a pasted token or an app's secret was entered for (brokerlocal.ConnectionRecord.Servers).
	Servers    []string
	Generation uint64 // a pool's store: the sign-in's number (NewGeneration), which a renewal keeps; else 0
	// Fingerprint identifies this stored credential (CredentialMeta.Fingerprint); set by the store.
	Fingerprint [32]byte
	Revision    int64 // CredentialMeta.Revision; set by the store
	// App made the credential, nil when that isn't known: a pasted token, or a sign-in from before this was recorded.
	App *App
	// Consents say for whom a person agreed to it. Whether one still holds is what Tx.Consents says.
	Consents []Consent
}

// Meta returns the credential's metadata without the secret.
func (c Credential) Meta() CredentialMeta {
	return CredentialMeta{Connection: c.Connection, Slot: c.Slot, Kind: c.Kind, Version: c.Version,
		ExpiresAt: c.ExpiresAt, Scopes: slices.Clone(c.Scopes), ClientID: c.ClientID, Variant: c.Variant, Local: c.Local,
		Servers: slices.Clone(c.Servers), Generation: c.Generation, Fingerprint: c.Fingerprint, Revision: c.Revision}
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
	Variant    string
	StoredAt   time.Time
	Local      bool // set on the broker host (06 OAuth apps: a host-set app is not replaceable over the tunnel)
	Servers    []string
	Generation uint64
	// Fingerprint is SHA-256 of the stored ciphertext: it changes on every write (each seal draws a fresh nonce),
	// even when Version repeats because the slot was deleted and set again. It reveals nothing of the secret.
	Fingerprint [32]byte
	// Revision orders the credentials of this store: a later one has a higher revision, also in the same millisecond, after
	// a slot was deleted and set again, and after the clock went back. A store restored from a backup counts on from the
	// backup's, so revisions compare only within one run of the broker: the gateway goes by the run first (Hello.run).
	// 0 for a row stored without one.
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
	Servers  []string `cbor:"servers,omitempty"`
	Gen      uint64   `cbor:"gen,omitempty"` // only in a pool's store
	Rev      int64    `cbor:"rev,omitempty"`
	Variant  string   `cbor:"variant,omitempty"`
}

func (r credRow) meta() CredentialMeta {
	m := CredentialMeta{Connection: r.Con, Slot: r.Slot, Kind: r.Kind, Version: r.Version,
		Scopes: brokerlocal.ScopesOf(r.Scopes, r.NoScopes), ClientID: r.ClientID, Variant: r.Variant, StoredAt: time.UnixMilli(r.At).UTC(), Local: r.Local,
		Servers: slices.Clone(r.Servers), Generation: r.Gen, Fingerprint: sha256.Sum256(r.CT), Revision: r.Rev}
	if r.Exp != 0 {
		m.ExpiresAt = time.Unix(r.Exp, 0).UTC()
	}
	return m
}

// sealedPayload is what is encrypted: the secret together with the metadata the broker acts on, so that expiry, scopes, the
// client id and the servers are authenticated too. The row keeps plain copies only for listing without decrypting.
type sealedPayload struct {
	Identity *CredentialIdentity `cbor:"identity,omitempty"`
	Secret   []byte              `cbor:"secret"`
	Exp      int64               `cbor:"exp"`
	Scopes   []string            `cbor:"scopes"`
	NoScopes bool                `cbor:"no_scopes,omitempty"`
	ClientID string              `cbor:"client_id"`
	Servers  []string            `cbor:"servers,omitempty"`
	Gen      uint64              `cbor:"gen,omitempty"`
	Variant  string              `cbor:"variant,omitempty"`
	// App and Consents have no copy in the row, so a broker that doesn't know them still lists the credential and can
	// replace or delete it. It can't open it: the decoder refuses unknown fields. They are left out when there is nothing to
	// say, so that it opens every other credential.
	App      *App      `cbor:"app,omitempty"`
	Consents []Consent `cbor:"consents,omitempty"`
}

// SealedCredential is a credential version encrypted for the store, ready for Tx.PutCredential.
type SealedCredential struct {
	row      credRow
	consents []Consent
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
	case c.Secret.Empty() || len(c.SecretUnsent()) > MaxSecretBytes:
		return fmt.Errorf("%w: secret size", ErrInvalid)
	}
	return validConsents(c)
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
	ref, err := s.storeKey(ctx)
	if err != nil {
		return nil, err
	}
	var exp int64
	if !c.ExpiresAt.IsZero() {
		exp = c.ExpiresAt.Unix()
	}
	pt, err := dcbor.Marshal(sealedPayload{Identity: c.Identity, Secret: c.SecretUnsent(), Exp: exp, Scopes: c.Scopes, NoScopes: brokerlocal.NoScopes(c.Scopes),
		ClientID: c.ClientID, Servers: c.Servers, Gen: c.Generation, App: c.App, Consents: c.Consents, Variant: c.Variant})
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
		ClientID: c.ClientID, Exp: exp, At: s.now().UnixMilli(), Local: c.Local, Servers: slices.Clone(c.Servers), Gen: c.Generation,
		Variant: c.Variant}
	return &SealedCredential{row: row, consents: slices.Clone(c.Consents)}, nil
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
// returns ErrVersionConflict otherwise, so two writers that read the same version can't both commit. A pool's store also
// returns ErrRetired and ErrKeyReplaced.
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
	var prev *credRow
	if ok {
		prev = &cur
	}
	if err := t.admit(sc.row, prev); err != nil {
		return err
	}
	if err := t.noteConsents(sc.row.Con, sc.row.Slot, sc.consents); err != nil {
		return err
	}
	creds := t.tx.Bucket(bucketCreds)
	rev, err := creds.NextSequence()
	if err != nil {
		return err
	}
	sc.row.Rev = int64(rev) //nolint:gosec // G115: a count
	b, err := dcbor.Marshal(sc.row)
	if err != nil {
		return err
	}
	if ok {
		t.goes(sc.row.Con)
	}
	return creds.Put(credKey(sc.row.Con, sc.row.Slot), b)
}

func (t *Tx) goes(con string) {
	if !slices.Contains(t.gone, con) {
		t.gone = append(t.gone, con)
	}
}

// RecordServers writes servers to the row of a credential that was stored without any. It needs no decryption, so the row
// alone holds them; those of a credential sealed with its servers are never changed.
func (t *Tx) RecordServers(con, slot string, servers []string) error {
	r, ok, err := t.credRow(con, slot)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	if len(r.Servers) > 0 {
		return fmt.Errorf("%w: the credential has its servers", ErrInvalid)
	}
	r.Servers = slices.Clone(servers)
	b, err := dcbor.Marshal(r)
	if err != nil {
		return err
	}
	return t.tx.Bucket(bucketCreds).Put(credKey(con, slot), b)
}

// DeleteCredential destroys the credential in a slot. It reports whether one existed.
func (t *Tx) DeleteCredential(con, slot string) (bool, error) {
	b := t.tx.Bucket(bucketCreds)
	k := credKey(con, slot)
	if b.Get(k) == nil {
		return false, nil
	}
	if t.s.managed { // its sign-in stays the slot's newest, so it can't come back
		if _, err := t.retire(); err != nil {
			return false, err
		}
	}
	if err := errors.Join(t.endEntries(con, slot), t.deleteMCPContinuations(con, slot)); err != nil {
		return false, err
	}
	t.goes(con)
	return true, b.Delete(k)
}

// DeleteCredentials destroys every credential of a connection but those in the slots of keep. It goes by the rows' keys, so
// a row that can't be read goes too.
func (t *Tx) DeleteCredentials(con string, keep ...string) error {
	p := con + "\x00"
	var slots []string // first, because deleting moves the cursor
	c := t.tx.Bucket(bucketCreds).Cursor()
	for k, _ := c.Seek([]byte(p)); k != nil && strings.HasPrefix(string(k), p); k, _ = c.Next() {
		if slot := string(k[len(p):]); !slices.Contains(keep, slot) {
			slots = append(slots, slot)
		}
	}
	for _, slot := range slots {
		if _, err := t.DeleteCredential(con, slot); err != nil {
			return err
		}
	}
	return nil
}

// Credential opens the current credential of a slot. ErrNotFound if the slot is empty; ErrCorrupt if the row
// doesn't open (moved, tampered, or wrapped under a key the backend no longer has).
func (s *Store) Credential(ctx context.Context, con, slot string) (Credential, error) {
	for {
		row, err := s.row(con, slot)
		if err != nil {
			return Credential{}, err
		}
		c, err := s.open(ctx, row)
		if err != nil && s.managed {
			// The store key may have been replaced between reading the row and opening it.
			if now, rerr := s.row(con, slot); rerr != nil || now.KRef != row.KRef {
				continue
			}
		}
		return c, err
	}
}

func (s *Store) row(con, slot string) (credRow, error) {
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
		if s.managed {
			return t.checkRow(r) // an old row that came back may still have its key
		}
		return nil
	})
	return row, err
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
	var p sealedPayload
	err = dcbor.Unmarshal(pt, &p)
	clear(pt)
	if err != nil || len(p.Secret) == 0 || p.Gen != r.Gen {
		return Credential{}, fmt.Errorf("%w: credential payload", ErrCorrupt)
	}
	c := Credential{Identity: p.Identity, Connection: r.Con, Slot: r.Slot, Kind: r.Kind, Version: r.Version, Secret: NewSecret(p.Secret),
		Scopes: brokerlocal.ScopesOf(p.Scopes, p.NoScopes), ClientID: p.ClientID, Variant: p.Variant, Local: r.Local, Servers: p.Servers, Generation: p.Gen,
		App: p.App, Consents: p.Consents, Fingerprint: sha256.Sum256(r.CT), Revision: r.Rev}
	if len(p.Servers) == 0 {
		c.Servers = slices.Clone(r.Servers) // RecordServers
	}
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
	_, err := s.SealAndPut(ctx, c, expect, func(t *Tx, put func() error) error {
		if of != nil {
			if m, ok, err := t.CredentialMeta(c.Connection, c.Slot); err != nil {
				return err
			} else if !ok || m.Fingerprint != *of {
				return ErrVersionConflict
			}
		}
		return put()
	})
	if err != nil {
		return Credential{}, err
	}
	got, err := s.Credential(ctx, c.Connection, c.Slot)
	if err != nil {
		return Credential{}, err
	}
	if got.Version != expect+1 || subtle.ConstantTimeCompare(got.SecretUnsent(), c.SecretUnsent()) != 1 {
		return Credential{}, errors.Join(ErrVersionConflict, errors.New("store: read-back differs from the committed credential"))
	}
	return got, nil
}

// SealAndPut seals c as the version after expect and runs fn in a transaction, where put stores it (PutCredential). When
// a pool's store key is replaced meanwhile, both run again: a credential the service gave only once isn't lost to it. It returns the
// stored credential's revision (CredentialMeta.Revision).
func (s *Store) SealAndPut(ctx context.Context, c Credential, expect uint32, fn func(t *Tx, put func() error) error) (int64, error) {
	recovered := false
	for {
		before, err := s.storeKey(ctx)
		if err != nil {
			return 0, err
		}
		sc, err := s.Seal(ctx, c, expect+1)
		if err == nil {
			err = s.Update(func(t *Tx) error { return fn(t, func() error { return t.PutCredential(sc, expect) }) })
		}
		if err == nil {
			return sc.Revision(), nil
		}
		if !s.managed || ctx.Err() != nil {
			return 0, err
		}
		if errors.Is(err, keywrap.ErrNotFound) && !recovered {
			kerr := s.replaceLostKey(ctx)
			if kerr == nil {
				recovered = true // the new key can have the lost one's name, so the look below doesn't tell
				continue
			}
			if errors.Is(kerr, ErrKeyUnknown) {
				return 0, kerr
			}
		}
		if now, kerr := s.storeKey(ctx); kerr != nil || now == before {
			return 0, err
		}
	}
}
