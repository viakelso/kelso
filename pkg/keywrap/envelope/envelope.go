// Package envelope is the KeyWrapper that keeps each workspace's keys in the database, wrapped by the deployment's
// root key (ADR-0046):
//
//	root key (rootkey.Root: the keyring file, a cloud KMS, Vault transit) — one per deployment or cell
//	  └─ workspace key versions (this package): one 32-byte secret per workspace, purpose and version, stored
//	     wrapped by the root key with the workspace, purpose, key id and version as associated data
//	       └─ DEKs (keys.Manager, pkg/aead): one per secret, wrapped by the workspace's data key
//
// The plaintext workspace keys exist only in this process's memory while a call uses them, and in a short cache of
// unwrapped keys (CacheTTL; expired entries are dropped and zeroed whenever a key is unwrapped); every call still
// reads the key's record, so a disabled or destroyed key stops at once.
// Crypto-shredding a workspace (ScheduleDestroy) deletes its wrapped keys: what the workspace's DEKs wrap can then
// never be opened again, by this gateway or from a database copy taken afterwards (a copy taken before keeps the
// wrapped keys; ADR-0046 Backups).
//
// keywrap.WorkspaceDeployment keys (the gateway identity, the root key itself) are not workspace keys: Split routes
// them to the keyring that holds them.
package envelope

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/rootkey"
)

// Backend is the KeyRef.Backend of this package.
const Backend = "envelope"

// Algorithms of workspace keys.
const (
	AlgAES256  = "A256GCM"
	AlgEd25519 = "Ed25519"
	AlgHMAC    = "HS256"
)

// State is a stored key's state.
type State string

// States. A destroyed key has no wrapped secret left.
const (
	StateActive    State = "active"
	StateDisabled  State = "disabled"
	StateDestroyed State = "destroyed"
)

// CacheTTL bounds how long an unwrapped workspace key stays in memory (11 KeyWrapper interface: ≤ 5 min).
const CacheTTL = 5 * time.Minute

// Material is one stored workspace key version.
type Material struct {
	Workspace keywrap.WorkspaceID
	Purpose   keywrap.Purpose
	KeyID     string
	Version   uint32
	Alg       string
	Wrapped   []byte      // the secret wrapped by Root; nil once destroyed
	Root      rootkey.Ref // the root key version that wrapped it
	State     State
	CreatedAt time.Time
}

// Store keeps Material. The gateway's is a Postgres table under row-level security (gateway/internal/keys); Memory
// is for tests. Every method is scoped to one workspace. envtest.RunStore is its conformance suite.
type Store interface {
	// Insert adds a version. ErrExists if the workspace already has that purpose and version; keywrap.ErrDisabled if
	// any key of the workspace is disabled or destroyed. That check and the insert are atomic with respect to Disable
	// and Destroy, so a key made while the workspace is being shredded never survives it.
	Insert(ctx context.Context, m Material) error
	// Get returns one version; keywrap.ErrNotFound if there is none.
	Get(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, version uint32) (Material, error)
	// Latest returns the newest version of a purpose; keywrap.ErrNotFound if there is none.
	Latest(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (Material, error)
	// List returns every version of every purpose of the workspace, destroyed ones included.
	List(ctx context.Context, wsp keywrap.WorkspaceID) ([]Material, error)
	// Rewrap replaces a version's wrapped secret and root reference, only while it is still wrapped under from (a
	// compare-and-set, so two rewraps can't interleave); false when it no longer was.
	Rewrap(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, version uint32, from rootkey.Ref, wrapped []byte, to rootkey.Ref) (bool, error)
	// Disable marks every key of the workspace disabled; Destroy marks them destroyed and deletes their wrapped
	// secrets. Both are sticky: a destroyed key never becomes active again.
	Disable(ctx context.Context, wsp keywrap.WorkspaceID) error
	Destroy(ctx context.Context, wsp keywrap.WorkspaceID) error
}

// ErrExists is returned by Store.Insert for a version that exists.
var ErrExists = errors.New("envelope: key version already exists")

// Wrapper is the envelope KeyWrapper. It is safe for concurrent use.
type Wrapper struct {
	root  rootkey.Root
	st    Store
	now   func() time.Time
	ttl   time.Duration
	mu    sync.Mutex
	cache map[cacheKey]cached
}

var _ keywrap.KeyWrapper = (*Wrapper)(nil)

type cacheKey struct {
	ref  keywrap.KeyRef
	hash [32]byte // of the wrapped secret: a rewrap or a new secret never hits an old entry
}

type cached struct {
	secret []byte
	until  time.Time
}

// Option configures a Wrapper.
type Option func(*Wrapper)

// WithClock sets the clock (tests).
func WithClock(now func() time.Time) Option { return func(w *Wrapper) { w.now = now } }

// WithCacheTTL sets how long unwrapped keys are cached; 0 disables the cache, values above CacheTTL are clamped.
func WithCacheTTL(d time.Duration) Option {
	return func(w *Wrapper) { w.ttl = min(max(d, 0), CacheTTL) }
}

// New returns a Wrapper over a root key and a store.
func New(root rootkey.Root, st Store, opts ...Option) *Wrapper {
	w := &Wrapper{root: root, st: st, now: time.Now, ttl: CacheTTL, cache: map[cacheKey]cached{}}
	for _, o := range opts {
		o(w)
	}
	return w
}

func algFor(p keywrap.Purpose) (string, bool) {
	switch p {
	case keywrap.PurposeData, keywrap.PurposeEventQueue, keywrap.PurposeFileHandle, keywrap.PurposeCredential:
		return AlgAES256, true
	case keywrap.PurposeTokenSign, keywrap.PurposeGrantSign, keywrap.PurposeLogSign:
		return AlgEd25519, true
	case keywrap.PurposeMAC, keywrap.PurposeEventCursor:
		return AlgHMAC, true
	}
	return "", false
}

// materialAAD binds a wrapped workspace key to where it belongs: a wrapped key copied to another workspace's row,
// purpose or version doesn't unwrap.
func materialAAD(m Material) []byte {
	return aead.Frame("envelope.key", string(m.Workspace), string(m.Purpose), m.KeyID, strconv.FormatUint(uint64(m.Version), 10), m.Alg)
}

// wrapAAD binds a DEK wrapped by a workspace data key to that key, in addition to the caller's AAD.
func wrapAAD(ref keywrap.KeyRef, aad []byte) []byte {
	b := aead.Frame("envelope.wrap", string(ref.Workspace), string(ref.Purpose), ref.KeyID, strconv.FormatUint(uint64(ref.Version), 10))
	return append(b, aad...)
}

func refOf(m Material) keywrap.KeyRef {
	return keywrap.KeyRef{Backend: Backend, Workspace: m.Workspace, Purpose: m.Purpose, KeyID: m.KeyID, Version: m.Version}
}

func describe(ref keywrap.KeyRef) string {
	return fmt.Sprintf("key %s version %d (workspace %s, purpose %s)", ref.KeyID, ref.Version, ref.Workspace, ref.Purpose)
}

// secret returns the plaintext key ref names, checking the backend, the algorithm and the stored state on every call.
func (w *Wrapper) secret(ctx context.Context, ref keywrap.KeyRef, alg string) ([]byte, error) {
	if ref.Backend != Backend {
		return nil, fmt.Errorf("%w: backend %q", keywrap.ErrUnsupported, ref.Backend)
	}
	if ref.Workspace == keywrap.WorkspaceDeployment {
		return nil, fmt.Errorf("%w: deployment keys are not workspace keys", keywrap.ErrUnsupported)
	}
	m, err := w.st.Get(ctx, ref.Workspace, ref.Purpose, ref.Version)
	if err != nil {
		return nil, err
	}
	if m.KeyID != ref.KeyID {
		return nil, fmt.Errorf("%w: %s", keywrap.ErrNotFound, describe(ref))
	}
	if m.State != StateActive || m.Wrapped == nil {
		return nil, fmt.Errorf("%w: %s", keywrap.ErrDisabled, describe(ref))
	}
	if m.Alg != alg {
		return nil, fmt.Errorf("%w: %s is %s", keywrap.ErrUnsupported, describe(ref), m.Alg)
	}
	ck := cacheKey{ref: ref, hash: sha256.Sum256(m.Wrapped)}
	now := w.now()
	if w.ttl > 0 {
		w.mu.Lock()
		c, ok := w.cache[ck]
		if ok && now.Before(c.until) {
			s := slices.Clone(c.secret)
			w.mu.Unlock()
			return s, nil
		}
		w.mu.Unlock()
	}
	s, err := w.root.Unwrap(ctx, m.Root, m.Wrapped, materialAAD(m))
	if err != nil {
		return nil, fmt.Errorf("envelope: %s: %w", describe(ref), err)
	}
	if len(s) != aead.KeySize {
		return nil, fmt.Errorf("envelope: %s: unwrapped key has the wrong size", describe(ref))
	}
	if w.ttl > 0 {
		w.mu.Lock()
		w.sweep(now)
		w.cache[ck] = cached{secret: slices.Clone(s), until: now.Add(w.ttl)}
		w.mu.Unlock()
	}
	return s, nil
}

// Wrap encrypts dek (32 bytes) under the workspace data key ref, binding aad and ref.
func (w *Wrapper) Wrap(ctx context.Context, ref keywrap.KeyRef, dek []byte, aad []byte) (keywrap.WrappedKey, error) {
	if len(dek) != aead.KeySize {
		return keywrap.WrappedKey{}, errors.New("envelope: DEK must be 32 bytes")
	}
	s, err := w.secret(ctx, ref, AlgAES256)
	if err != nil {
		return keywrap.WrappedKey{}, err
	}
	ct, err := aead.SealWithKey(s, dek, wrapAAD(ref, aad))
	if err != nil {
		return keywrap.WrappedKey{}, err
	}
	return keywrap.WrappedKey{Ref: ref, Ciphertext: ct}, nil
}

// Unwrap reverses Wrap. A wrong AAD, another workspace's key or tampering is keywrap.ErrUnwrap.
func (w *Wrapper) Unwrap(ctx context.Context, wk keywrap.WrappedKey, aad []byte) ([]byte, error) {
	s, err := w.secret(ctx, wk.Ref, AlgAES256)
	if err != nil {
		return nil, err
	}
	dek, err := aead.OpenWithKey(s, wk.Ciphertext, wrapAAD(wk.Ref, aad))
	if err != nil {
		return nil, keywrap.ErrUnwrap
	}
	return dek, nil
}

// Sign signs message with the Ed25519 key ref (pure Ed25519).
func (w *Wrapper) Sign(ctx context.Context, ref keywrap.KeyRef, message []byte) ([]byte, error) {
	s, err := w.secret(ctx, ref, AlgEd25519)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(ed25519.NewKeyFromSeed(s), message), nil
}

// Public returns the ed25519.PublicKey of a signing key.
func (w *Wrapper) Public(ctx context.Context, ref keywrap.KeyRef) (crypto.PublicKey, error) {
	s, err := w.secret(ctx, ref, AlgEd25519)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(s).Public(), nil
}

// MAC computes HMAC-SHA-256 over the length-framed purpose label and data, as the keyring file does.
func (w *Wrapper) MAC(ctx context.Context, ref keywrap.KeyRef, purpose string, data []byte) ([]byte, error) {
	if purpose == "" {
		return nil, errors.New("envelope: MAC purpose label is empty")
	}
	s, err := w.secret(ctx, ref, AlgHMAC)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, s)
	m.Write(binary.BigEndian.AppendUint32(nil, uint32(len(purpose)))) //nolint:gosec // short label
	m.Write([]byte(purpose))
	m.Write(data)
	return m.Sum(nil), nil
}

// Current returns the newest version of the workspace's key for purpose: keywrap.ErrNotFound if there is none,
// keywrap.ErrDisabled if the workspace's keys are disabled or destroyed.
func (w *Wrapper) Current(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	if wsp == keywrap.WorkspaceDeployment {
		return keywrap.KeyRef{}, fmt.Errorf("%w: deployment keys are not workspace keys", keywrap.ErrUnsupported)
	}
	m, err := w.st.Latest(ctx, wsp, p)
	if err != nil {
		return keywrap.KeyRef{}, err
	}
	if m.State != StateActive {
		return keywrap.KeyRef{}, fmt.Errorf("%w: workspace %s", keywrap.ErrDisabled, wsp)
	}
	return refOf(m), nil
}

// Rotate creates a new version of the workspace's key for purpose (version 1 when there is none), wrapped by the
// root key's current version. A workspace with a disabled or destroyed key gets no new one.
func (w *Wrapper) Rotate(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	return w.RotateAbove(ctx, wsp, p, 0)
}

// RotateAbove is Rotate with the new version above floor as well (signer.AboveRotator): a signing purpose that comes
// back from another signing backend keeps its versions rising (ADR-0047).
func (w *Wrapper) RotateAbove(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, floor uint32) (keywrap.KeyRef, error) {
	if wsp == keywrap.WorkspaceDeployment || wsp == "" {
		return keywrap.KeyRef{}, fmt.Errorf("%w: not a workspace", keywrap.ErrUnsupported)
	}
	alg, ok := algFor(p)
	if !ok {
		return keywrap.KeyRef{}, fmt.Errorf("%w: purpose %q", keywrap.ErrUnsupported, p)
	}
	all, err := w.st.List(ctx, wsp)
	if err != nil {
		return keywrap.KeyRef{}, err
	}
	if floor == ^uint32(0) {
		return keywrap.KeyRef{}, fmt.Errorf("%w: no version above %d", keywrap.ErrUnsupported, floor)
	}
	m := Material{Workspace: wsp, Purpose: p, Alg: alg, State: StateActive, CreatedAt: w.now().UTC(), Version: floor + 1}
	for _, x := range all {
		if x.State != StateActive {
			return keywrap.KeyRef{}, fmt.Errorf("%w: workspace %s", keywrap.ErrDisabled, wsp)
		}
		if x.Purpose == p {
			m.KeyID = x.KeyID
			m.Version = max(m.Version, x.Version+1)
		}
	}
	if m.KeyID == "" {
		if m.KeyID, err = newKeyID(); err != nil {
			return keywrap.KeyRef{}, err
		}
	}
	secret := make([]byte, aead.KeySize)
	if _, err := rand.Read(secret); err != nil {
		return keywrap.KeyRef{}, err
	}
	if m.Root, err = w.root.Current(ctx); err != nil {
		return keywrap.KeyRef{}, fmt.Errorf("envelope: root key: %w", err)
	}
	if m.Wrapped, err = w.root.Wrap(ctx, m.Root, secret, materialAAD(m)); err != nil {
		return keywrap.KeyRef{}, err
	}
	if err := w.st.Insert(ctx, m); err != nil {
		return keywrap.KeyRef{}, err
	}
	return refOf(m), nil
}

// Disable makes the workspace's keys unusable at once. Their wrapped secrets stay, so an operator could still
// inspect what was disabled; ScheduleDestroy deletes them.
func (w *Wrapper) Disable(ctx context.Context, wsp keywrap.WorkspaceID) error {
	if wsp == keywrap.WorkspaceDeployment {
		return fmt.Errorf("%w: deployment keys are never disabled here", keywrap.ErrUnsupported)
	}
	w.purge(wsp)
	err := w.st.Disable(ctx, wsp)
	w.purge(wsp)
	return err
}

// ScheduleDestroy crypto-shreds the workspace: its wrapped keys are deleted at once (the database has no waiting
// period to offer; a dedicated KMS key per workspace would have one). after is ignored.
func (w *Wrapper) ScheduleDestroy(ctx context.Context, wsp keywrap.WorkspaceID, _ time.Duration) error {
	if wsp == keywrap.WorkspaceDeployment {
		return fmt.Errorf("%w: deployment keys are never destroyed here", keywrap.ErrUnsupported)
	}
	w.purge(wsp)
	err := w.st.Destroy(ctx, wsp)
	w.purge(wsp)
	return err
}

func (w *Wrapper) purge(wsp keywrap.WorkspaceID) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for k, c := range w.cache {
		if k.ref.Workspace == wsp {
			clear(c.secret)
			delete(w.cache, k)
		}
	}
}

// sweep drops the expired entries, so an unwrapped key leaves memory after CacheTTL even when nothing asks for it
// again (a rewrapped or rotated-out key never would). Each entry owns its bytes (callers get copies), so they are
// zeroed as far as Go allows. Called with mu held.
func (w *Wrapper) sweep(now time.Time) {
	for k, c := range w.cache {
		if !now.Before(c.until) {
			clear(c.secret)
			delete(w.cache, k)
		}
	}
}

// cachedKeys returns how many unwrapped keys the cache holds (tests).
func (w *Wrapper) cachedKeys() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.cache)
}

// Rewrapped counts what RewrapRoot did for one workspace.
type Rewrapped struct {
	Moved, Current, Destroyed int
}

// RewrapRoot moves every key of the workspaces onto the root key's current version: each wrapped secret is unwrapped
// with the version that wrapped it and wrapped again with the current one (the secret, and so every DEK and
// signature, is unchanged). Run it after rootkey.Root.Rotate, for every workspace of the deployment; the old root
// version can be retired in its backend once every workspace reports nothing left on it. Safe to run again or
// concurrently: a version another run moved first is skipped.
func (w *Wrapper) RewrapRoot(ctx context.Context, wsp keywrap.WorkspaceID) (Rewrapped, error) {
	var out Rewrapped
	to, err := w.root.Current(ctx)
	if err != nil {
		return out, fmt.Errorf("envelope: root key: %w", err)
	}
	all, err := w.st.List(ctx, wsp)
	if err != nil {
		return out, err
	}
	for _, m := range all {
		switch {
		case m.Wrapped == nil:
			out.Destroyed++
			continue
		case m.Root == to:
			out.Current++
			continue
		}
		s, err := w.root.Unwrap(ctx, m.Root, m.Wrapped, materialAAD(m))
		if err != nil {
			return out, fmt.Errorf("envelope: rewrap %s: %w", describe(refOf(m)), err)
		}
		nw, err := w.root.Wrap(ctx, to, s, materialAAD(m))
		if err != nil {
			return out, err
		}
		ok, err := w.st.Rewrap(ctx, wsp, m.Purpose, m.Version, m.Root, nw, to)
		if err != nil {
			return out, err
		}
		if ok {
			out.Moved++
		} else {
			out.Current++
		}
	}
	return out, nil
}

// RootVersions lists the root key versions the workspace's stored keys are wrapped under, for an operator deciding
// whether an old root version can be retired.
func (w *Wrapper) RootVersions(ctx context.Context, wsp keywrap.WorkspaceID) ([]rootkey.Ref, error) {
	all, err := w.st.List(ctx, wsp)
	if err != nil {
		return nil, err
	}
	var out []rootkey.Ref
	for _, m := range all {
		if m.Wrapped != nil && !slices.Contains(out, m.Root) {
			out = append(out, m.Root)
		}
	}
	return out, nil
}

func newKeyID() (string, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "wk_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)), nil
}
