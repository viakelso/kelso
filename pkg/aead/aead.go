// Package aead is envelope encryption for secrets kelso holds (11 Key hierarchy, 11 AEAD framing): a fresh
// AES-256-GCM data encryption key (DEK) per record version, wrapped under a key-encryption key through
// keywrap.KeyWrapper, with associated data that binds the ciphertext to its row.
//
// The AAD is length-framed, so field boundaries can't be shifted:
//
//	aad = "kelso.aad.v1" ‖ frame(purpose) ‖ frame(workspace) ‖ frame(table) ‖ frame(row_id) ‖ frame(field) ‖ frame(version)
//	frame(x) = uint32_be(len(x)) ‖ x;  version is its decimal ASCII form
//
// The broker uses the same framing with purpose "credential" and the fields broker group, connection, slot, kind
// and version (CredentialAAD). A ciphertext copied to another row, field, workspace, purpose or version fails to open,
// and so does its wrapped DEK, which is wrapped with the same AAD.
//
// The key must belong to the same workspace and purpose as the row: a workspace's rows are sealed only under that
// workspace's KEK. SealRow and OpenRow enforce this; callers of Seal and Open with a hand-built AAD must ensure it.
//
// Together with pkg/keywrap, this is the only package that constructs ciphers (17 Module boundaries).
package aead

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"viakelso.com/kelso/pkg/keywrap"
)

// KeySize is the size of a DEK and of an AES-256 key.
const KeySize = 32

// NonceSize is the GCM nonce size; Overhead is nonce plus tag.
const (
	NonceSize = 12
	Overhead  = NonceSize + 16
)

// AADTag is the domain-separation prefix of every AAD.
const AADTag = "kelso.aad.v1"

// PurposeCredential is the AAD purpose of broker-held service credentials.
const PurposeCredential = string(keywrap.PurposeCredential)

// ErrOpen is returned when a ciphertext doesn't open: wrong key, wrong AAD or tampering. It carries no detail.
var ErrOpen = errors.New("aead: open failed")

// Frame returns AADTag followed by each field length-framed. Use AAD or CredentialAAD unless a new layout is
// specified in the design.
func Frame(fields ...string) []byte {
	n := len(AADTag)
	for _, f := range fields {
		n += 4 + len(f)
	}
	b := make([]byte, 0, n)
	b = append(b, AADTag...)
	for _, f := range fields {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f))) //nolint:gosec // field values are short identifiers
		b = append(b, f...)
	}
	return b
}

// AAD binds a gateway-held secret to its row: purpose, workspace, table, row id, field and record version.
func AAD(purpose keywrap.Purpose, workspace, table, rowID, field string, version uint32) []byte {
	return Frame(string(purpose), workspace, table, rowID, field, strconv.FormatUint(uint64(version), 10))
}

// CredentialAAD binds a broker-held service credential: workspace, broker group, connection, slot, kind and version.
func CredentialAAD(workspace, brokerGroup, connection, slot, kind string, version uint32) []byte {
	return Frame(PurposeCredential, workspace, brokerGroup, connection, slot, kind, strconv.FormatUint(uint64(version), 10))
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("aead: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SealWithKey encrypts plaintext under a raw AES-256 key with a random nonce and returns nonce ‖ ciphertext ‖ tag.
// It is the primitive under envelope encryption and KeyWrapper backends; callers outside pkg/aead and pkg/keywrap
// use Seal.
func SealWithKey(key, plaintext, aad []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, NonceSize, NonceSize+len(plaintext)+g.Overhead())
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return g.Seal(out, out[:NonceSize], plaintext, aad), nil
}

// OpenWithKey reverses SealWithKey. Any failure is ErrOpen.
func OpenWithKey(key, sealed, aad []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, ErrOpen
	}
	if len(sealed) < Overhead {
		return nil, ErrOpen
	}
	pt, err := g.Open(nil, sealed[:NonceSize], sealed[NonceSize:], aad)
	if err != nil {
		return nil, ErrOpen
	}
	return pt, nil
}

// Sealed is an envelope-encrypted record: the ciphertext (stored as <field>_enc), the wrapped DEK (<field>_wdek)
// and the key reference it is wrapped under (<field>_kref, see MarshalKeyRef).
type Sealed struct {
	Ciphertext []byte
	Wrapped    keywrap.WrappedKey
}

// Seal encrypts plaintext with a fresh DEK and wraps the DEK under ref, binding aad to both.
func Seal(ctx context.Context, kw keywrap.KeyWrapper, ref keywrap.KeyRef, plaintext, aad []byte) (Sealed, error) {
	dek := make([]byte, KeySize)
	defer clear(dek)
	if _, err := rand.Read(dek); err != nil {
		return Sealed{}, err
	}
	ct, err := SealWithKey(dek, plaintext, aad)
	if err != nil {
		return Sealed{}, err
	}
	w, err := kw.Wrap(ctx, ref, dek, aad)
	if err != nil {
		return Sealed{}, fmt.Errorf("aead: wrap DEK: %w", err)
	}
	return Sealed{Ciphertext: ct, Wrapped: w}, nil
}

// Open unwraps the DEK with aad and decrypts. A wrong AAD or tampering is ErrOpen (or keywrap.ErrUnwrap); a key
// the backend no longer holds is keywrap.ErrNotFound naming the key reference.
func Open(ctx context.Context, kw keywrap.KeyWrapper, s Sealed, aad []byte) ([]byte, error) {
	dek, err := kw.Unwrap(ctx, s.Wrapped, aad)
	if err != nil {
		return nil, fmt.Errorf("aead: unwrap DEK: %w", err)
	}
	defer clear(dek)
	return OpenWithKey(dek, s.Ciphertext, aad)
}

// Rewrap re-wraps the DEK of s under the key to (KEK rotation, 11 Rotation). The ciphertext is unchanged.
func Rewrap(ctx context.Context, kw keywrap.KeyWrapper, s Sealed, aad []byte, to keywrap.KeyRef) (Sealed, error) {
	dek, err := kw.Unwrap(ctx, s.Wrapped, aad)
	if err != nil {
		return Sealed{}, fmt.Errorf("aead: unwrap DEK: %w", err)
	}
	defer clear(dek)
	w, err := kw.Wrap(ctx, to, dek, aad)
	if err != nil {
		return Sealed{}, fmt.Errorf("aead: wrap DEK: %w", err)
	}
	return Sealed{Ciphertext: s.Ciphertext, Wrapped: w}, nil
}

// ErrKeyMismatch is returned by SealRow and OpenRow when the key belongs to another workspace or purpose than the row.
var ErrKeyMismatch = errors.New("aead: key belongs to another workspace or purpose than the row")

// Row identifies the field of a gateway row a secret belongs to; its AAD is AAD(Purpose, Workspace, Table, RowID,
// Field, Version).
type Row struct {
	Purpose   keywrap.Purpose
	Workspace keywrap.WorkspaceID
	Table     string
	RowID     string
	Field     string
	Version   uint32
}

// AAD returns the row's associated data.
func (r Row) AAD() []byte {
	return AAD(r.Purpose, string(r.Workspace), r.Table, r.RowID, r.Field, r.Version)
}

func (r Row) matches(ref keywrap.KeyRef) bool {
	return r.Workspace != "" && ref.Workspace == r.Workspace && ref.Purpose == r.Purpose
}

// SealRow is Seal with the AAD built from row, refusing a key of another workspace or purpose (ErrKeyMismatch).
func SealRow(ctx context.Context, kw keywrap.KeyWrapper, ref keywrap.KeyRef, row Row, plaintext []byte) (Sealed, error) {
	if !row.matches(ref) {
		return Sealed{}, ErrKeyMismatch
	}
	return Seal(ctx, kw, ref, plaintext, row.AAD())
}

// OpenRow is Open with the AAD built from row, refusing a record wrapped under another workspace's or purpose's key.
func OpenRow(ctx context.Context, kw keywrap.KeyWrapper, s Sealed, row Row) ([]byte, error) {
	if !row.matches(s.Wrapped.Ref) {
		return nil, ErrKeyMismatch
	}
	return Open(ctx, kw, s, row.AAD())
}

// MarshalKeyRef returns the text stored in a key_ref / <field>_kref column.
func MarshalKeyRef(ref keywrap.KeyRef) (string, error) {
	if ref.Backend == "" || ref.KeyID == "" {
		return "", errors.New("aead: incomplete key reference")
	}
	b, err := json.Marshal(ref)
	return string(b), err
}

// ParseKeyRef reverses MarshalKeyRef.
func ParseKeyRef(s string) (keywrap.KeyRef, error) {
	var ref keywrap.KeyRef
	d := json.NewDecoder(strings.NewReader(s))
	d.DisallowUnknownFields()
	if err := d.Decode(&ref); err != nil || ref.Backend == "" || ref.KeyID == "" || d.More() {
		return keywrap.KeyRef{}, errors.New("aead: malformed key reference")
	}
	return ref, nil
}
