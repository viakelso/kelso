// Package keys manages a workspace's keys over a keywrap.KeyWrapper (11 Key hierarchy, 11 Rotation, ADR-0012).
//
// The key material stays in the KeyWrapper backend. This package keeps the workspace_keys records that say which
// backend key version serves each workspace and purpose and where it is in its life:
//
//	next     → staged: published (Verifiers: JWKS, broker keysets, log verifiers) before anything uses it;
//	           signs only transition documents through SignWith; at most one per workspace and purpose
//	active   → used to wrap, sign and MAC; exactly one per workspace and purpose
//	retiring → still unwraps and verifies (old DEKs, tokens and grants in flight); signs only transition documents
//	           through SignWith while it is the newest retiring version and inside its overlap
//	disabled → unusable; crypto-shredding disables every key of a workspace at once
//
// Rotations that must be announced before use (11 Rotation, 06 Gateway keys) are two steps, Stage and Activate:
//
//   - token-sign: Stage, publish the new key in JWKS (Verifiers) for as long as clients cache it, then Activate;
//   - grant-sign: Stage, sign the keyset that contains the new key with the current (previous) key (Sign), push it
//     to brokers, then Activate, so no grant carries a kid a broker hasn't received;
//   - log-sign: Stage, sign the announcing checkpoint with both keys (Sign and SignWith on the staged version), then
//     Activate.
//
// Rotate does both steps at once, for keys nobody outside the gateway verifies (data, mac). RotateMAC rotates the
// MAC purposes with an overlap; RotateKEK rotates the purposes that wrap data keys, whose previous versions stay
// retiring until the re-wrap job (keys/rewrap) has moved every stored data key off them and retires them (ADR-0053).
//
// The records, not the backend's notion of "current", decide which version is used: every backend call names the
// exact KeyRef (backend, key id, version) recorded for the workspace. A backend rotation whose transaction then fails
// leaves an unrecorded backend version that nothing uses; the next Stage moves past it.
//
// Every method runs inside store.WithWorkspace, so the records are under row-level security like everything else.
// Sign, MAC, NewDEK and OpenDEK each read the records in a short transaction: one database round trip per call.
// Before unwrapping, a stored key reference must name the caller's workspace and a version the workspace's records still
// allow, checked on every call (cache hits included), so a disabled or shredded key stops working at once on every
// replica, and a wrapped DEK copied from another workspace's row doesn't reach the backend.
//
// Errors never contain key material, DEKs or plaintext.
package keys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// Status is a key record's lifecycle state (workspace_keys.status).
type Status string

// Statuses. 'destroyed' exists in the schema for backends that report destruction; this package doesn't set it.
const (
	StatusNext      Status = "next"
	StatusActive    Status = "active"
	StatusRetiring  Status = "retiring"
	StatusDisabled  Status = "disabled"
	StatusDestroyed Status = "destroyed"
)

// Purposes is every purpose a gateway workspace has a key for (11 Key hierarchy). PurposeCredential is broker-only. The
// later purposes (event-queue, event-cursor, file-handle) are created for workspaces that predate them by Ensure at
// start.
var Purposes = []keywrap.Purpose{
	keywrap.PurposeData, keywrap.PurposeTokenSign, keywrap.PurposeGrantSign, keywrap.PurposeLogSign, keywrap.PurposeMAC,
	keywrap.PurposeEventQueue, keywrap.PurposeEventCursor,
	keywrap.PurposeFileHandle,
}

// SigningPurposes are the workspace purposes whose keys sign (ADR-0047 inventory): token-sign (access tokens),
// grant-sign (grants and broker keysets) and log-sign (audit checkpoints).
var SigningPurposes = []keywrap.Purpose{keywrap.PurposeTokenSign, keywrap.PurposeGrantSign, keywrap.PurposeLogSign}

// signing reports whether a purpose's key is asymmetric (Sign, Public).
func signing(p keywrap.Purpose) bool { return slices.Contains(SigningPurposes, p) }

// MACPurposes are the workspace purposes whose keys are HMAC-SHA-256 keys (ADR-0053 inventory): mac (list cursors,
// remote sign-in tickets, step-up challenges, DPoP nonces, audit keyed hashes) and event-cursor (subscription cursors).
var MACPurposes = []keywrap.Purpose{keywrap.PurposeMAC, keywrap.PurposeEventCursor}

// KEKPurposes are the workspace purposes whose keys wrap data keys stored next to ciphertext (ADR-0053 inventory):
// data (approval inputs, withheld values, the broker CA key, the audit pin), event-queue (subscription keys) and
// file-handle (file handles' sealed inputs).
var KEKPurposes = []keywrap.Purpose{keywrap.PurposeData, keywrap.PurposeEventQueue, keywrap.PurposeFileHandle}

// RotateEvery is the rotation schedule (11 Rotation). The MAC keys have none: they rotate on demand (RotateMAC).
var RotateEvery = map[keywrap.Purpose]time.Duration{
	keywrap.PurposeData:      365 * 24 * time.Hour,
	keywrap.PurposeTokenSign: 90 * 24 * time.Hour,
	keywrap.PurposeGrantSign: 30 * 24 * time.Hour,
	keywrap.PurposeLogSign:   365 * 24 * time.Hour,
}

// Overlap is how long a rotated-out key keeps verifying before ExpireRetired disables it (11 Rotation, ADR-0047,
// ADR-0053). Token keys: 1 hour, four times the longest access token (15 min), so every token signed before the
// rotation expires inside it; a longer overlap would only keep a rotated-out key able to mint tokens for longer. Grant
// keys: 7 days, so a broker offline for up to a week still receives the keyset the previous key signed. Log keys:
// none, the previous key retires at the checkpoint both keys signed (the audit pins close its window there, and it
// may sign nothing after it). MAC keys: 24 hours, so a list cursor or an event cursor handed out just before the
// rotation still works for a day (tickets, challenges and nonces live minutes). Purposes not listed (the data KEKs)
// stay retiring until the re-wrap job has moved every data key off them and retires them (keys/rewrap).
var Overlap = map[keywrap.Purpose]time.Duration{
	keywrap.PurposeTokenSign:   time.Hour,
	keywrap.PurposeGrantSign:   7 * 24 * time.Hour,
	keywrap.PurposeLogSign:     0,
	keywrap.PurposeMAC:         24 * time.Hour,
	keywrap.PurposeEventCursor: 24 * time.Hour,
}

// MinOverlap is the shortest overlap RotateSigning and RotateMAC accept without RevokePrevious: below it, tokens and
// grants signed just before the rotation could stop verifying before they expire (access tokens live at most 15 min,
// grants 60 s, plus clock skew), and so could remote sign-in tickets (10 min) and DPoP nonces (10 min).
var MinOverlap = map[keywrap.Purpose]time.Duration{
	keywrap.PurposeTokenSign:   20 * time.Minute,
	keywrap.PurposeGrantSign:   5 * time.Minute,
	keywrap.PurposeMAC:         15 * time.Minute,
	keywrap.PurposeEventCursor: 15 * time.Minute,
}

// MaxDEKCacheTTL caps how long an unwrapped DEK stays in memory (11 KeyWrapper interface: ≤ 5 min).
const MaxDEKCacheTTL = 5 * time.Minute

// Errors.
var (
	ErrNotProvisioned = errors.New("keys: no active key for this workspace and purpose")
	ErrBadPurpose     = errors.New("keys: operation not valid for this key purpose")
	ErrForeignRef     = errors.New("keys: key reference does not belong to this workspace or purpose")
	ErrKeyUnusable    = errors.New("keys: key version is disabled or unknown")
	ErrActive         = errors.New("keys: the active key can't be disabled; rotate first")
	ErrBackend        = errors.New("keys: key backend returned an inconsistent key")
	ErrStaged         = errors.New("keys: a staged key already exists for this purpose; activate or disable it")
	ErrNotStaged      = errors.New("keys: no staged key for this purpose")
	ErrNotDue         = errors.New("keys: the purpose's rotation is not due, or another rotation of it is under way")
	ErrNotSealed      = errors.New("keys: the keys are destroyed only when their workspace is sealed for deletion")
	ErrNotSigner      = errors.New("keys: this key version may not sign now")
)

// Key is one key version of a workspace.
type Key struct {
	ID          string
	Purpose     keywrap.Purpose
	Version     uint32
	Ref         keywrap.KeyRef
	Status      Status
	PublicKey   crypto.PublicKey // signing purposes only
	NotBefore   time.Time
	RetireAfter *time.Time // retiring keys with a fixed overlap
	CreatedAt   time.Time
}

// Manager manages workspace keys. It is safe for concurrent use.
type Manager struct {
	st    *store.Store
	kw    keywrap.KeyWrapper
	sg    keywrap.Signer // the signing purposes' backend: kw unless WithSigner (ADR-0047)
	ownSg bool           // sg is a backend of its own (WithSigner), shredded separately
	now   func() time.Time
	cache *dekCache
}

// Option configures a Manager.
type Option func(*Manager)

// WithClock sets the clock for not_before, overlaps, rotation schedules and the DEK cache (tests).
func WithClock(now func() time.Time) Option { return func(m *Manager) { m.now = now } }

// WithDEKCacheTTL sets how long unwrapped DEKs are cached; 0 disables the cache, values above MaxDEKCacheTTL are
// clamped to it.
func WithDEKCacheTTL(d time.Duration) Option {
	return func(m *Manager) { m.cache.ttl = min(max(d, 0), MaxDEKCacheTTL) }
}

// WithSigner sets the backend of the signing purposes (ADR-0047): token, grant and log keys are created, read and
// used through it, by the key reference each record names; every other purpose stays with the KeyWrapper. The
// default is the KeyWrapper itself (the file backend). A signer.Mux keeps earlier versions in their old backend
// reachable, so moving a workspace's signing keys to a KMS is one RotateSigning per purpose.
func WithSigner(s keywrap.Signer) Option { return func(m *Manager) { m.sg, m.ownSg = s, true } }

// New returns a Manager over st and kw. The DEK cache defaults to MaxDEKCacheTTL.
func New(st *store.Store, kw keywrap.KeyWrapper, opts ...Option) *Manager {
	m := &Manager{st: st, kw: kw, sg: kw, now: time.Now, cache: newDEKCache(MaxDEKCacheTTL, 4096)}
	for _, o := range opts {
		o(m)
	}
	return m
}

// backend is where keys of p live: the signer for the signing purposes, the KeyWrapper for the rest.
func (m *Manager) backend(p keywrap.Purpose) keywrap.Signer {
	if signing(p) {
		return m.sg
	}
	return m.kw
}

// rotateAbove makes a new backend version of p numbered above floor when the backend can (signer.AboveRotator),
// so records keep rising when signing keys move between backends.
func (m *Manager) rotateAbove(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose, floor int32) (keywrap.KeyRef, error) {
	b := m.backend(p)
	if ar, ok := b.(interface {
		RotateAbove(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, floor uint32) (keywrap.KeyRef, error)
	}); ok && floor > 0 {
		return ar.RotateAbove(ctx, keywrap.WorkspaceID(wsp), p, uint32(floor))
	}
	return b.Rotate(ctx, keywrap.WorkspaceID(wsp), p)
}

// Provision creates the active key record of every purpose that has none yet, from the backend's current key. It
// runs in the caller's transaction, so it fits store.BootstrapParams.Provision; it is idempotent.
func (m *Manager) Provision(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
	if err := checkWorkspace(wsp); err != nil {
		return err
	}
	for _, p := range Purposes {
		_, err := q.GetActiveWorkspaceKey(ctx, string(wsp), string(p))
		if err == nil {
			continue
		}
		if !store.IsNotFound(err) {
			return fmt.Errorf("keys: provision %s: %w", p, err)
		}
		ref, err := m.backend(p).Current(store.Join(ctx, q), keywrap.WorkspaceID(wsp), p)
		if err != nil {
			return fmt.Errorf("keys: provision %s: %w", p, err)
		}
		if _, err := m.insert(ctx, q, wsp, p, ref, StatusActive); err != nil {
			return err
		}
	}
	return nil
}

// Backend creates the backend's first version of every purpose that has none yet (a keyring creates no key by
// itself). It is idempotent; Provision then records them.
func (m *Manager) Backend(ctx context.Context, wsp ids.WorkspaceID) error {
	if err := checkWorkspace(wsp); err != nil {
		return err
	}
	for _, p := range Purposes {
		_, err := m.backend(p).Current(ctx, keywrap.WorkspaceID(wsp), p)
		switch {
		case errors.Is(err, keywrap.ErrNotFound):
			if _, err := m.backend(p).Rotate(ctx, keywrap.WorkspaceID(wsp), p); err != nil {
				return fmt.Errorf("keys: create %s: %w", p, err)
			}
		case err != nil:
			return fmt.Errorf("keys: read %s: %w", p, err)
		}
	}
	return nil
}

// Ensure gives an existing workspace a key of every purpose, in the backend and in its records: a workspace created by
// an earlier release gets the purposes added since (event-queue, event-cursor, file-handle). The gateway runs it at
// start.
func (m *Manager) Ensure(ctx context.Context, wsp ids.WorkspaceID) error {
	if err := m.Backend(ctx, wsp); err != nil {
		return err
	}
	return m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error { return m.Provision(ctx, q, wsp) })
}

func checkWorkspace(wsp ids.WorkspaceID) error {
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return store.ErrBadWorkspace
	}
	return nil
}

// insert records a backend key version. The reference must name this workspace and purpose and a version above every
// recorded one (records never go back to an older or reused backend version).
func (m *Manager) insert(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, p keywrap.Purpose, ref keywrap.KeyRef, st Status) (Key, error) {
	if ref.Workspace != keywrap.WorkspaceID(wsp) || ref.Purpose != p || ref.Backend == "" || ref.KeyID == "" {
		return Key{}, ErrBackend
	}
	version, err := v32(ref.Version)
	if err != nil {
		return Key{}, ErrBackend
	}
	highest, err := q.MaxWorkspaceKeyVersion(ctx, string(wsp), string(p))
	if err != nil {
		return Key{}, fmt.Errorf("keys: read %s versions: %w", p, err)
	}
	if version <= highest {
		return Key{}, ErrBackend
	}
	var pub []byte
	if signing(p) {
		pk, err := m.sg.Public(store.Join(ctx, q), ref)
		if err != nil {
			return Key{}, fmt.Errorf("keys: public key of %s v%d: %w", p, ref.Version, err)
		}
		if pub, err = x509.MarshalPKIXPublicKey(pk); err != nil {
			return Key{}, fmt.Errorf("keys: public key of %s v%d: %w", p, ref.Version, err)
		}
	}
	row, err := q.InsertWorkspaceKey(ctx, store.InsertWorkspaceKeyParams{
		WorkspaceID: string(wsp),
		ID:          ids.New(ids.PrefixKey),
		Purpose:     string(p),
		KeyRef:      FormatRef(ref),
		Version:     version,
		Status:      string(st),
		PublicKey:   pub,
		NotBefore:   m.now(),
	})
	if err != nil {
		return Key{}, fmt.Errorf("keys: record %s v%d: %w", p, ref.Version, err)
	}
	return toKey(row)
}

// Current returns the active key of a purpose.
func (m *Manager) Current(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose) (Key, error) {
	if err := checkWorkspace(wsp); err != nil {
		return Key{}, err
	}
	var k Key
	err := m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		var err error
		k, err = active(ctx, q, wsp, p)
		return err
	})
	return k, err
}

func active(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, p keywrap.Purpose) (Key, error) {
	row, err := q.GetActiveWorkspaceKey(ctx, string(wsp), string(p))
	if store.IsNotFound(err) {
		return Key{}, ErrNotProvisioned
	}
	if err != nil {
		return Key{}, fmt.Errorf("keys: read %s: %w", p, err)
	}
	return toKey(row)
}

// Stage creates a new backend version and records it as the purpose's staged ('next') key. It is published by
// Verifiers at once but signs, wraps and MACs nothing until Activate (SignWith excepted). ErrStaged if one is
// already staged.
//
// The backend call runs inside the transaction under a lock on the workspace and purpose, so stages and activations
// of one workspace and purpose serialize. If the transaction fails after the backend rotated, workspace keys kept in
// the database (Material) roll back with it; a backend outside it holds a version no record names, which is never
// used, and the next Stage records a higher one.
func (m *Manager) Stage(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose) (Key, error) {
	return m.stage(ctx, wsp, p, false)
}

// stage is Stage; with ifDue it stages only when the active key's schedule (RotateEvery) has come, decided under the
// purpose lock, so gateway instances that all found the purpose due rotate it once (ErrNotDue for the others).
func (m *Manager) stage(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose, ifDue bool) (Key, error) {
	if err := checkWorkspace(wsp); err != nil {
		return Key{}, err
	}
	if !slices.Contains(Purposes, p) {
		return Key{}, ErrBadPurpose
	}
	var k Key
	err := m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		if err := q.LockWorkspaceKeyPurpose(ctx, string(wsp), string(p)); err != nil {
			return fmt.Errorf("keys: lock %s: %w", p, err)
		}
		cur, err := q.LockActiveWorkspaceKey(ctx, string(wsp), string(p))
		if store.IsNotFound(err) {
			return ErrNotProvisioned
		} else if err != nil {
			return fmt.Errorf("keys: lock %s: %w", p, err)
		}
		if every, ok := RotateEvery[p]; ifDue && (!ok || m.now().Before(cur.NotBefore.Add(every))) {
			return ErrNotDue
		}
		if _, err := q.LockNextWorkspaceKey(ctx, string(wsp), string(p)); err == nil {
			return ErrStaged
		} else if !store.IsNotFound(err) {
			return fmt.Errorf("keys: read staged %s: %w", p, err)
		}
		highest, err := q.MaxWorkspaceKeyVersion(ctx, string(wsp), string(p))
		if err != nil {
			return fmt.Errorf("keys: read %s versions: %w", p, err)
		}
		ref, err := m.rotateAbove(store.Join(ctx, q), wsp, p, highest)
		if err != nil {
			return fmt.Errorf("keys: rotate %s in backend: %w", p, err)
		}
		k, err = m.insert(ctx, q, wsp, p, ref, StatusNext)
		return err
	})
	if err != nil {
		return Key{}, err
	}
	return k, nil
}

// Activate makes the staged key active and moves the previous active key to retiring, with retire_after set from
// Overlap. The caller decides when the staged key has been published long enough (JWKS caches, broker keysets).
func (m *Manager) Activate(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose) (Key, error) {
	var after *time.Time
	if d, ok := Overlap[p]; ok {
		t := m.now().Add(d)
		after = &t
	}
	k, _, err := m.activate(ctx, wsp, p, after, false)
	return k, err
}

// activate makes the staged key active. The previous active key retires with retire_after set to after (nil: until
// disabled explicitly); with revoke it and every retiring key of the purpose are disabled instead, in the same
// transaction, and returned.
func (m *Manager) activate(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose, after *time.Time, revoke bool) (Key, []Key, error) {
	if err := checkWorkspace(wsp); err != nil {
		return Key{}, nil, err
	}
	var (
		k       Key
		revoked []Key
	)
	err := m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		if err := q.LockWorkspaceKeyPurpose(ctx, string(wsp), string(p)); err != nil {
			return fmt.Errorf("keys: lock %s: %w", p, err)
		}
		old, err := q.LockActiveWorkspaceKey(ctx, string(wsp), string(p))
		if store.IsNotFound(err) {
			return ErrNotProvisioned
		} else if err != nil {
			return fmt.Errorf("keys: lock %s: %w", p, err)
		}
		next, err := q.LockNextWorkspaceKey(ctx, string(wsp), string(p))
		if store.IsNotFound(err) {
			return ErrNotStaged
		} else if err != nil {
			return fmt.Errorf("keys: lock staged %s: %w", p, err)
		}
		if _, err := q.RetireWorkspaceKey(ctx, after, string(wsp), old.ID); err != nil {
			return fmt.Errorf("keys: retire %s v%d: %w", p, old.Version, err)
		}
		if n, err := q.ActivateWorkspaceKey(ctx, m.now(), string(wsp), next.ID); err != nil || n != 1 {
			return fmt.Errorf("keys: activate %s v%d: %w (%d rows)", p, next.Version, err, n)
		}
		if revoke {
			rows, err := q.ListWorkspaceKeys(ctx, string(wsp), string(p))
			if err != nil {
				return fmt.Errorf("keys: list %s: %w", p, err)
			}
			for _, r := range rows {
				if Status(r.Status) != StatusRetiring {
					continue
				}
				if _, err := q.DisableWorkspaceKey(ctx, string(wsp), r.ID); err != nil {
					return fmt.Errorf("keys: revoke %s v%d: %w", p, r.Version, err)
				}
				r.Status = string(StatusDisabled)
				rk, err := toKey(r)
				if err != nil {
					return err
				}
				revoked = append(revoked, rk)
			}
		}
		row, err := q.GetActiveWorkspaceKey(ctx, string(wsp), string(p))
		if err != nil {
			return fmt.Errorf("keys: read %s: %w", p, err)
		}
		k, err = toKey(row)
		return err
	})
	if err != nil {
		return Key{}, nil, err
	}
	return k, revoked, nil
}

// SigningRotation is what RotateSigning did.
type SigningRotation struct {
	// New is the new key: active for token-sign and grant-sign; staged ('next') for log-sign, which the audit log
	// activates after the next checkpoint, the one both keys sign.
	New Key
	// Activated reports whether New is active now.
	Activated bool
	// RetireAfter is when the previous key stops verifying (token-sign, grant-sign; nil when revoked or log-sign).
	RetireAfter *time.Time
	// Revoked are the versions disabled at once (RevokePrevious).
	Revoked []Key
}

// RotateSigningOptions tune RotateSigning.
type RotateSigningOptions struct {
	// Overlap is how long the previous key keeps verifying; 0 means Overlap[p]. Below MinOverlap[p] is refused
	// unless RevokePrevious.
	Overlap time.Duration
	// RevokePrevious is the incident path: the previous key and every retiring key of the purpose are disabled at
	// once, with no overlap. Tokens and grants they signed stop verifying: clients refresh, and every broker
	// re-pins the grant keyset locally (the keyset now comes from a key no broker pins; ADR-0047 runbook). For log-sign it has no further effect: the previous
	// key's pinned window closes at the dual-signed checkpoint that activates the new one, and it never signs again.
	RevokePrevious bool
	// IfDue rotates only when the active key's schedule (RotateEvery) has come and no other rotation of the purpose
	// is under way, decided under the purpose lock; ErrNotDue otherwise. The serve sweep sets it, so several gateway
	// instances that all saw the purpose due rotate it once: a second rotation right after the first would make the
	// first new key the one that signs keysets, which brokers still pinning the old key cannot verify.
	IfDue bool
}

// ErrOverlap is returned for an overlap shorter than MinOverlap without RevokePrevious.
var ErrOverlap = errors.New("keys: overlap shorter than the longest-lived artefact the key signs; use --revoke-previous to cut it")

// ErrNotBegun is returned for a rotation of a grant key that begins later (a clock was ahead when it was made) without
// RevokePrevious.
var ErrNotBegun = errors.New("keys: the active key begins later")

// ErrNoOverlap is returned for an Overlap on log-sign: the previous log key retires at the checkpoint both keys sign,
// so there is no overlap to set.
var ErrNoOverlap = errors.New("keys: log-sign has no overlap: the previous key retires at the checkpoint both keys sign")

// RotateSigning rotates one signing purpose of the workspace (ADR-0047; kelso-gateway keys rotate-signing):
//
//   - token-sign: a new key is staged and activated at once. Verifiers (JWKS and the gateway's own token check)
//     publish both; the gateway refetches its verifiers on an unknown kid, so no token fails. The previous key
//     verifies for the overlap.
//   - grant-sign: the same. A broker that meets the new kid asks for the keyset, which the previous key signs while
//     the overlap lasts (tunnelhub), so every broker that already pins the previous key moves on by itself.
//   - log-sign: a new key is staged only. The next checkpoint is signed by both keys, which is what moves the audit
//     pins to it, and the audit log then activates it.
//
// A staged key that already exists is used instead of making another.
func (m *Manager) RotateSigning(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose, o RotateSigningOptions) (SigningRotation, error) {
	if !signing(p) {
		return SigningRotation{}, ErrBadPurpose
	}
	if p == keywrap.PurposeLogSign && o.Overlap != 0 {
		return SigningRotation{}, ErrNoOverlap
	}
	if p == keywrap.PurposeGrantSign && !o.RevokePrevious && !o.IfDue {
		// It would retire before it begins, and a broker that has its keyset takes none with an earlier date.
		if cur, err := m.Current(ctx, wsp, p); err != nil {
			return SigningRotation{}, err
		} else if cur.NotBefore.After(m.now()) {
			return SigningRotation{}, ErrNotBegun
		}
	}
	return m.rotateWithOverlap(ctx, wsp, p, o)
}

// rotateWithOverlap is RotateSigning and RotateMAC: stage, then (but for log-sign) activate with the previous key
// retiring after the overlap, or revoked.
func (m *Manager) rotateWithOverlap(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose, o RotateSigningOptions) (SigningRotation, error) {
	overlap := o.Overlap
	if overlap == 0 {
		overlap = Overlap[p]
	}
	if !o.RevokePrevious && overlap < MinOverlap[p] {
		return SigningRotation{}, ErrOverlap
	}
	staged, err := m.stage(ctx, wsp, p, o.IfDue)
	if errors.Is(err, ErrStaged) && o.IfDue {
		return SigningRotation{}, ErrNotDue
	}
	if errors.Is(err, ErrStaged) {
		staged, err = m.staged(ctx, wsp, p)
	}
	if err != nil {
		return SigningRotation{}, err
	}
	if p == keywrap.PurposeLogSign {
		return SigningRotation{New: staged}, nil
	}
	var after *time.Time
	if !o.RevokePrevious {
		t := m.now().Add(overlap)
		after = &t
	}
	k, revoked, err := m.activate(ctx, wsp, p, after, o.RevokePrevious)
	if err != nil {
		return SigningRotation{}, err
	}
	return SigningRotation{New: k, Activated: true, RetireAfter: after, Revoked: revoked}, nil
}

// ActivateStaged activates the purpose's staged key if there is one (the audit log, after the checkpoint both log
// keys signed). It reports whether it did.
func (m *Manager) ActivateStaged(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose) (bool, error) {
	_, err := m.Activate(ctx, wsp, p)
	if errors.Is(err, ErrNotStaged) {
		return false, nil
	}
	return err == nil, err
}

// Staged reports whether the purpose has a staged key.
func (m *Manager) Staged(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose) (bool, error) {
	_, err := m.staged(ctx, wsp, p)
	if errors.Is(err, ErrNotStaged) {
		return false, nil
	}
	return err == nil, err
}

// staged returns the purpose's staged key.
func (m *Manager) staged(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose) (Key, error) {
	all, err := m.Keys(ctx, wsp, p)
	if err != nil {
		return Key{}, err
	}
	for _, k := range all {
		if k.Status == StatusNext {
			return k, nil
		}
	}
	return Key{}, ErrNotStaged
}

// Rotate stages and activates in one call, for keys that need no announcement before use (data, mac). A key that
// is already staged is activated instead of staging another; when a concurrent Rotate activated it first, the
// result is that rotation's key.
func (m *Manager) Rotate(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose) (Key, error) {
	if _, err := m.Stage(ctx, wsp, p); err != nil && !errors.Is(err, ErrStaged) {
		return Key{}, err
	}
	k, err := m.Activate(ctx, wsp, p)
	if errors.Is(err, ErrNotStaged) {
		return m.Current(ctx, wsp, p)
	}
	return k, err
}

// Keys lists every recorded version of a purpose, oldest first.
func (m *Manager) Keys(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose) ([]Key, error) {
	if err := checkWorkspace(wsp); err != nil {
		return nil, err
	}
	var out []Key
	err := m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ListWorkspaceKeys(ctx, string(wsp), string(p))
		if err != nil {
			return fmt.Errorf("keys: list %s: %w", p, err)
		}
		for _, r := range rows {
			k, err := toKey(r)
			if err != nil {
				return err
			}
			out = append(out, k)
		}
		return nil
	})
	return out, err
}

// Signer returns the key of a signing purpose to sign with now: the active one. One made while a clock was ahead begins
// later, and whoever checks its dates refuses what it signs until then; so long it is the newest retiring one, if its overlap
// lasts.
func (m *Manager) Signer(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose) (Key, error) {
	active, err := m.Current(ctx, wsp, p)
	if err != nil || !active.NotBefore.After(m.now()) {
		return active, err
	}
	ks, err := m.Verifiers(ctx, wsp, p)
	if err != nil {
		return Key{}, err
	}
	if i := slices.IndexFunc(ks, func(k Key) bool { return k.Status == StatusRetiring }); i >= 0 && !ks[i].NotBefore.After(m.now()) {
		return ks[i], nil
	}
	return active, nil
}

// Verifiers returns the keys to publish for a signing purpose now (JWKS, broker keysets, log verifiers): the staged
// one, the active one and retiring ones whose overlap hasn't ended, newest first.
func (m *Manager) Verifiers(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose) ([]Key, error) {
	if !signing(p) {
		return nil, ErrBadPurpose
	}
	all, err := m.Keys(ctx, wsp, p)
	if err != nil {
		return nil, err
	}
	now := m.now()
	var out []Key
	for _, k := range slices.Backward(all) {
		if k.Status == StatusNext || k.Status == StatusActive || (k.Status == StatusRetiring && (k.RetireAfter == nil || now.Before(*k.RetireAfter))) {
			out = append(out, k)
		}
	}
	return out, nil
}

// ExpireRetired disables retiring keys whose overlap has ended and returns them.
func (m *Manager) ExpireRetired(ctx context.Context, wsp ids.WorkspaceID) ([]Key, error) {
	if err := checkWorkspace(wsp); err != nil {
		return nil, err
	}
	var out []Key
	err := m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.DisableExpiredWorkspaceKeys(ctx, string(wsp), m.now())
		if err != nil {
			return fmt.Errorf("keys: expire: %w", err)
		}
		for _, r := range rows {
			k, err := toKey(r)
			if err != nil {
				return err
			}
			out = append(out, k)
		}
		return nil
	})
	if len(out) > 0 {
		m.cache.purge(wsp)
	}
	return out, err
}

// DisableVersion disables one retiring version (e.g. a data KEK once the re-wrap job has moved every DEK off it) or
// cancels a staged one. The active version can't be disabled (ErrActive): rotate first.
func (m *Manager) DisableVersion(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose, version uint32) error {
	if err := checkWorkspace(wsp); err != nil {
		return err
	}
	v, err := v32(version)
	if err != nil {
		return err
	}
	err = m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		row, err := q.GetWorkspaceKeyVersion(ctx, string(wsp), string(p), v)
		if store.IsNotFound(err) {
			return ErrKeyUnusable
		}
		if err != nil {
			return fmt.Errorf("keys: read %s v%d: %w", p, version, err)
		}
		if Status(row.Status) == StatusActive {
			return ErrActive
		}
		_, err = q.DisableWorkspaceKey(ctx, string(wsp), row.ID)
		return err
	})
	m.cache.purge(wsp)
	return err
}

// Shred makes every key of the workspace unusable at once (11 Deletion and crypto-shredding): the backend disables
// them first, then the records follow. Destroy destroys them.
func (m *Manager) Shred(ctx context.Context, wsp ids.WorkspaceID) error {
	if err := checkWorkspace(wsp); err != nil {
		return err
	}
	m.cache.purge(wsp)
	if err := m.kw.Disable(ctx, keywrap.WorkspaceID(wsp)); err != nil {
		return fmt.Errorf("keys: disable in backend: %w", err)
	}
	if m.ownSg {
		if err := m.sg.Disable(ctx, keywrap.WorkspaceID(wsp)); err != nil {
			return fmt.Errorf("keys: disable in the signing backend: %w", err)
		}
	}
	err := m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		_, err := q.EndWorkspaceKeys(ctx, false, string(wsp))
		if store.IsNotFound(err) { // not sealed
			_, err = q.DisableAllWorkspaceKeys(ctx, string(wsp))
		}
		return err
	})
	m.cache.purge(wsp)
	return err
}

// Destroy destroys the keys of a sealed workspace for good, after Shred: in the backends, which may take until after has
// passed (a KMS), then in the records. It returns ErrNotSealed, and destroys nothing, while the workspace isn't sealed.
func (m *Manager) Destroy(ctx context.Context, wsp ids.WorkspaceID, after time.Duration) error {
	if err := checkWorkspace(wsp); err != nil {
		return err
	}
	records := func(destroy bool) error {
		return m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			_, err := q.EndWorkspaceKeys(ctx, destroy, string(wsp))
			if store.IsNotFound(err) {
				return ErrNotSealed
			}
			return err
		})
	}
	if err := records(false); err != nil {
		return err
	}
	m.cache.purge(wsp)
	if err := m.kw.ScheduleDestroy(ctx, keywrap.WorkspaceID(wsp), after); err != nil {
		return fmt.Errorf("keys: destroy in backend: %w", err)
	}
	if m.ownSg {
		if err := m.sg.ScheduleDestroy(ctx, keywrap.WorkspaceID(wsp), after); err != nil {
			return fmt.Errorf("keys: destroy in the signing backend: %w", err)
		}
	}
	return records(true)
}

// Due returns the purposes whose active key is older than its RotateEvery schedule.
func (m *Manager) Due(ctx context.Context, wsp ids.WorkspaceID) ([]keywrap.Purpose, error) {
	if err := checkWorkspace(wsp); err != nil {
		return nil, err
	}
	var out []keywrap.Purpose
	now := m.now()
	err := m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		for _, p := range Purposes {
			every, ok := RotateEvery[p]
			if !ok {
				continue
			}
			k, err := active(ctx, q, wsp, p)
			if err != nil {
				return err
			}
			if !now.Before(k.NotBefore.Add(every)) {
				out = append(out, p)
			}
		}
		return nil
	})
	return out, err
}

// Sign signs message with the active key of a signing purpose and returns the key that signed.
func (m *Manager) Sign(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose, message []byte) ([]byte, Key, error) {
	if !signing(p) {
		return nil, Key{}, ErrBadPurpose
	}
	k, err := m.Current(ctx, wsp, p)
	if err != nil {
		return nil, Key{}, err
	}
	sig, err := m.sg.Sign(ctx, k.Ref, message)
	if err != nil {
		return nil, Key{}, fmt.Errorf("keys: sign with %s v%d: %w", p, k.Version, err)
	}
	return sig, k, nil
}

// SignWith signs a transition document with a specific version of a signing purpose: the staged key (the log's
// checkpoint signed by both keys), the active key, or the newest retiring key while its overlap lasts (a document
// the previous key must vouch for after activation). Other versions get ErrNotSigner. Use Sign for everything else.
func (m *Manager) SignWith(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose, version uint32, message []byte) ([]byte, Key, error) {
	if err := checkWorkspace(wsp); err != nil {
		return nil, Key{}, err
	}
	if !signing(p) {
		return nil, Key{}, ErrBadPurpose
	}
	v, err := v32(version)
	if err != nil {
		return nil, Key{}, ErrNotSigner
	}
	var k Key
	now := m.now()
	err = m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ListWorkspaceKeys(ctx, string(wsp), string(p))
		if err != nil {
			return fmt.Errorf("keys: list %s: %w", p, err)
		}
		newestRetiring := int32(0)
		for _, r := range rows {
			if Status(r.Status) == StatusRetiring && r.Version > newestRetiring {
				newestRetiring = r.Version
			}
		}
		for _, r := range rows {
			if r.Version != v {
				continue
			}
			switch st := Status(r.Status); {
			case st == StatusNext, st == StatusActive:
			case st == StatusRetiring && r.Version == newestRetiring && (r.RetireAfter == nil || now.Before(*r.RetireAfter)):
			default:
				return ErrNotSigner
			}
			k, err = toKey(r)
			return err
		}
		return ErrNotSigner
	})
	if err != nil {
		return nil, Key{}, err
	}
	sig, err := m.sg.Sign(ctx, k.Ref, message)
	if err != nil {
		return nil, Key{}, fmt.Errorf("keys: sign with %s v%d: %w", p, k.Version, err)
	}
	return sig, k, nil
}

// MAC computes an HMAC with the workspace's active MAC key; label separates uses (pseudonyms, cursors, step-up).
func (m *Manager) MAC(ctx context.Context, wsp ids.WorkspaceID, label string, data []byte) ([]byte, Key, error) {
	k, err := m.Current(ctx, wsp, keywrap.PurposeMAC)
	if err != nil {
		return nil, Key{}, err
	}
	mac, err := m.kw.MAC(ctx, k.Ref, label, data)
	if err != nil {
		return nil, Key{}, fmt.Errorf("keys: mac with v%d: %w", k.Version, err)
	}
	return mac, k, nil
}

// RotateMAC rotates a MAC purpose (mac or event-cursor; ADR-0053; kelso-gateway keys rotate-mac): a new key becomes
// active at once and every new MAC is made with it; the previous key keeps verifying for the overlap (Overlap[p] by
// default, at least MinOverlap[p]) and ExpireRetired then disables it. RevokePrevious is the incident path: the
// previous key and every retiring one are disabled at once, and whatever they made (list and event cursors, remote
// sign-in tickets) stops verifying. MAC keys have no schedule, so IfDue is refused (ErrNotDue).
func (m *Manager) RotateMAC(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose, o RotateSigningOptions) (SigningRotation, error) {
	if !slices.Contains(MACPurposes, p) {
		return SigningRotation{}, ErrBadPurpose
	}
	if o.IfDue {
		return SigningRotation{}, ErrNotDue
	}
	return m.rotateWithOverlap(ctx, wsp, p, o)
}

// MACKeys returns the versions of the workspace's MAC key that verify now: the active one first, then the retiring
// ones inside their overlap, newest first.
func (m *Manager) MACKeys(ctx context.Context, wsp ids.WorkspaceID) ([]Key, error) {
	all, err := m.Keys(ctx, wsp, keywrap.PurposeMAC)
	if err != nil {
		return nil, err
	}
	now := m.now()
	var act, ret []Key
	for _, k := range slices.Backward(all) {
		switch {
		case k.Status == StatusActive:
			act = append(act, k)
		case verifies(k, now):
			ret = append(ret, k)
		}
	}
	if len(act) == 0 {
		return nil, ErrNotProvisioned
	}
	return append(act, ret...), nil
}

// verifies reports whether a retiring key is inside its overlap.
func verifies(k Key, now time.Time) bool {
	return k.Status == StatusRetiring && (k.RetireAfter == nil || now.Before(*k.RetireAfter))
}

// MACWith computes an HMAC with one version of the workspace's MAC key: the active one, or a retiring one inside its
// overlap; any other version is ErrKeyUnusable. It checks a MAC made before a rotation (a list cursor, a remote
// sign-in ticket) by the version the artefact carries.
func (m *Manager) MACWith(ctx context.Context, wsp ids.WorkspaceID, version uint32, label string, data []byte) ([]byte, Key, error) {
	if err := checkWorkspace(wsp); err != nil {
		return nil, Key{}, err
	}
	v, err := v32(version)
	if err != nil {
		return nil, Key{}, err
	}
	var k Key
	err = m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		row, err := q.GetWorkspaceKeyVersion(ctx, string(wsp), string(keywrap.PurposeMAC), v)
		if store.IsNotFound(err) {
			return ErrKeyUnusable
		}
		if err != nil {
			return fmt.Errorf("keys: read mac v%d: %w", version, err)
		}
		k, err = toKey(row)
		return err
	})
	if err != nil {
		return nil, Key{}, err
	}
	if k.Status != StatusActive && !verifies(k, m.now()) {
		return nil, Key{}, ErrKeyUnusable
	}
	mac, err := m.kw.MAC(ctx, k.Ref, label, data)
	if err != nil {
		return nil, Key{}, fmt.Errorf("keys: mac with v%d: %w", k.Version, err)
	}
	return mac, k, nil
}

// RotateKEK rotates a purpose that wraps stored data keys (data, event-queue, file-handle; ADR-0053; kelso-gateway
// keys rotate-workspace): a new version becomes active at once and wraps every new data key. The previous versions
// stay retiring and keep unwrapping what they wrapped until the re-wrap job (keys/rewrap) has moved every stored data
// key off them (RewrapDEKIn) and retires them (RetireKEKIn). A key already staged is activated instead.
func (m *Manager) RotateKEK(ctx context.Context, wsp ids.WorkspaceID, p keywrap.Purpose) (Key, error) {
	if !slices.Contains(KEKPurposes, p) {
		return Key{}, ErrBadPurpose
	}
	return m.Rotate(ctx, wsp, p)
}

// CurrentIn is Current reading the records in q's transaction.
func (m *Manager) CurrentIn(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, p keywrap.Purpose) (Key, error) {
	if err := checkWorkspace(wsp); err != nil {
		return Key{}, err
	}
	return active(ctx, q, wsp, p)
}

// RewrapDEKIn moves one stored data key onto the purpose's active KEK version, in q's transaction (the re-wrap job,
// ADR-0053): it unwraps w with the version w names, which must belong to this workspace and purpose and still be
// usable (active or retiring), and wraps the same data key under the active version with the same aad. The data key
// and the ciphertext it protects don't change. moved is false when w is already under the active version. The
// unwrapped data key is zeroed before it returns and never enters the DEK cache.
func (m *Manager) RewrapDEKIn(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, p keywrap.Purpose, w Wrapped, aad []byte) (out Wrapped, moved bool, err error) {
	if err := checkWorkspace(wsp); err != nil {
		return Wrapped{}, false, err
	}
	if !slices.Contains(KEKPurposes, p) {
		return Wrapped{}, false, ErrBadPurpose
	}
	to, err := active(ctx, q, wsp, p)
	if err != nil {
		return Wrapped{}, false, err
	}
	target := FormatRef(to.Ref)
	if w.KeyRef == target {
		return w, false, nil
	}
	ref, err := ParseRef(w.KeyRef)
	if err != nil {
		return Wrapped{}, false, err
	}
	if ref.Workspace != keywrap.WorkspaceID(wsp) || ref.Purpose != p {
		return Wrapped{}, false, ErrForeignRef
	}
	v, err := v32(ref.Version)
	if err != nil {
		return Wrapped{}, false, err
	}
	if err := usable(ctx, q, wsp, p, ref, v); err != nil {
		return Wrapped{}, false, err
	}
	ctx = store.Join(ctx, q)
	dek, err := m.kw.Unwrap(ctx, keywrap.WrappedKey{Ref: ref, Ciphertext: w.DEK}, aad)
	if err != nil {
		return Wrapped{}, false, fmt.Errorf("keys: unwrap with %s v%d: %w", p, ref.Version, err)
	}
	defer clear(dek)
	wk, err := m.kw.Wrap(ctx, to.Ref, dek, aad)
	if err != nil {
		return Wrapped{}, false, fmt.Errorf("keys: wrap with %s v%d: %w", p, to.Version, err)
	}
	if wk.Ref != to.Ref {
		return Wrapped{}, false, ErrBackend
	}
	return Wrapped{DEK: wk.Ciphertext, KeyRef: target}, true, nil
}

// RetireKEKIn disables, in q's transaction, every retiring version of a KEK purpose below version (the re-wrap job's
// last step, once no stored data key names them): from then on nothing they wrapped opens, on every replica. The
// active version is never touched. It returns the versions it disabled.
func (m *Manager) RetireKEKIn(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, p keywrap.Purpose, below uint32) ([]Key, error) {
	if err := checkWorkspace(wsp); err != nil {
		return nil, err
	}
	if !slices.Contains(KEKPurposes, p) {
		return nil, ErrBadPurpose
	}
	if err := q.LockWorkspaceKeyPurpose(ctx, string(wsp), string(p)); err != nil {
		return nil, fmt.Errorf("keys: lock %s: %w", p, err)
	}
	rows, err := q.ListWorkspaceKeys(ctx, string(wsp), string(p))
	if err != nil {
		return nil, fmt.Errorf("keys: list %s: %w", p, err)
	}
	var out []Key
	for _, r := range rows {
		if Status(r.Status) != StatusRetiring || r.Version <= 0 || uint32(r.Version) >= below {
			continue
		}
		if _, err := q.DisableWorkspaceKey(ctx, string(wsp), r.ID); err != nil {
			return nil, fmt.Errorf("keys: retire %s v%d: %w", p, r.Version, err)
		}
		r.Status = string(StatusDisabled)
		k, err := toKey(r)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	if len(out) > 0 {
		m.cache.purge(wsp) // OpenDEK reads the records on every call anyway; this drops what they'd refuse
	}
	return out, nil
}

// Wrapped is a DEK wrapped under a workspace data KEK, as stored next to a ciphertext: <field>_wdek and <field>_kref.
type Wrapped struct {
	DEK    []byte // the wrapped DEK (backend ciphertext)
	KeyRef string // FormatRef of the KEK version
}

// DEKSize is the DEK length: AES-256 (11 Key hierarchy).
const DEKSize = 32

// NewDEK returns a fresh random DEK and the same DEK wrapped under the workspace's active data KEK, bound to aad (the
// record's AEAD framing). Each DEK encrypts exactly one plaintext; the caller zeroes dek after use.
func (m *Manager) NewDEK(ctx context.Context, wsp ids.WorkspaceID, aad []byte) (dek []byte, w Wrapped, err error) {
	k, err := m.Current(ctx, wsp, keywrap.PurposeData)
	if err != nil {
		return nil, Wrapped{}, err
	}
	return m.newDEK(ctx, k, aad)
}

// NewDEKIn is NewDEK reading the workspace's records in q's transaction, for callers that already hold one (a second
// connection taken from the pool inside an open transaction can deadlock a saturated pool).
func (m *Manager) NewDEKIn(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, aad []byte) ([]byte, Wrapped, error) {
	if err := checkWorkspace(wsp); err != nil {
		return nil, Wrapped{}, err
	}
	k, err := active(ctx, q, wsp, keywrap.PurposeData)
	if err != nil {
		return nil, Wrapped{}, err
	}
	return m.newDEK(store.Join(ctx, q), k, aad)
}

func (m *Manager) newDEK(ctx context.Context, k Key, aad []byte) (dek []byte, w Wrapped, err error) {
	dek = make([]byte, DEKSize)
	_, _ = rand.Read(dek) // crypto/rand.Read never fails (Go 1.24+)
	wk, err := m.kw.Wrap(ctx, k.Ref, dek, aad)
	if err != nil {
		clear(dek)
		return nil, Wrapped{}, fmt.Errorf("keys: wrap with data v%d: %w", k.Version, err)
	}
	if wk.Ref != k.Ref {
		clear(dek)
		return nil, Wrapped{}, ErrBackend
	}
	return dek, Wrapped{DEK: wk.Ciphertext, KeyRef: FormatRef(k.Ref)}, nil
}

// OpenDEK unwraps a DEK of the workspace. The key reference must name this workspace and the data purpose, and the
// workspace's records must still allow that version (active or retiring). The records are read on every call, cache
// hits included, so disabling a version or shredding the workspace takes effect at once on every replica; the cache
// only saves the backend's unwrap. The caller zeroes the returned copy after use.
func (m *Manager) OpenDEK(ctx context.Context, wsp ids.WorkspaceID, w Wrapped, aad []byte) ([]byte, error) {
	if err := checkWorkspace(wsp); err != nil {
		return nil, err
	}
	ref, err := ParseRef(w.KeyRef)
	if err != nil {
		return nil, err
	}
	if ref.Workspace != keywrap.WorkspaceID(wsp) || ref.Purpose != keywrap.PurposeData {
		return nil, ErrForeignRef
	}
	v, err := v32(ref.Version)
	if err != nil {
		return nil, err
	}
	// The generation is read before the status check: a purge that happens after it makes put drop this DEK.
	gen := m.cache.generation(wsp)
	err = m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error { return usable(ctx, q, wsp, keywrap.PurposeData, ref, v) })
	if err != nil {
		return nil, err
	}
	return m.openDEK(ctx, wsp, ref, gen, w, aad)
}

// OpenDEKIn is OpenDEK reading the workspace's records in q's transaction (see NewDEKIn).
func (m *Manager) OpenDEKIn(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, w Wrapped, aad []byte) ([]byte, error) {
	if err := checkWorkspace(wsp); err != nil {
		return nil, err
	}
	ref, err := ParseRef(w.KeyRef)
	if err != nil {
		return nil, err
	}
	if ref.Workspace != keywrap.WorkspaceID(wsp) || ref.Purpose != keywrap.PurposeData {
		return nil, ErrForeignRef
	}
	v, err := v32(ref.Version)
	if err != nil {
		return nil, err
	}
	gen := m.cache.generation(wsp)
	if err := usable(ctx, q, wsp, keywrap.PurposeData, ref, v); err != nil {
		return nil, err
	}
	return m.openDEK(store.Join(ctx, q), wsp, ref, gen, w, aad)
}

// usable checks that the workspace's records still allow the key version ref names (active or retiring).
func usable(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, p keywrap.Purpose, ref keywrap.KeyRef, v int32) error {
	row, err := q.GetWorkspaceKeyVersion(ctx, string(wsp), string(p), v)
	if store.IsNotFound(err) {
		return ErrKeyUnusable
	}
	if err != nil {
		return fmt.Errorf("keys: read %s v%d: %w", p, ref.Version, err)
	}
	st := Status(row.Status)
	if (st != StatusActive && st != StatusRetiring) || row.KeyRef != FormatRef(ref) {
		return ErrKeyUnusable
	}
	return nil
}

func (m *Manager) openDEK(ctx context.Context, wsp ids.WorkspaceID, ref keywrap.KeyRef, gen uint64, w Wrapped, aad []byte) ([]byte, error) {
	ck := cacheKey(wsp, w, aad)
	if dek, ok := m.cache.get(ck, m.now()); ok {
		return dek, nil
	}
	dek, err := m.kw.Unwrap(ctx, keywrap.WrappedKey{Ref: ref, Ciphertext: w.DEK}, aad)
	if err != nil {
		return nil, fmt.Errorf("keys: unwrap with data v%d: %w", ref.Version, err)
	}
	// Inside a caller's transaction the key version may be one it made, which a rollback takes back; the next version
	// then gets the same reference, and an entry of the first would open what no stored key can.
	kept := bytes.Clone(dek)
	store.AfterCommit(ctx, func(context.Context) {
		m.cache.put(ck, wsp, gen, kept, m.now())
		clear(kept)
	})
	return dek, nil
}

// v32 converts a key version to the database's integer column; versions start at 1.
func v32(v uint32) (int32, error) {
	if v == 0 || v > math.MaxInt32 {
		return 0, ErrKeyUnusable
	}
	return int32(v), nil
}

func toKey(r store.WorkspaceKey) (Key, error) {
	ref, err := ParseRef(r.KeyRef)
	if err != nil {
		return Key{}, err
	}
	if r.Version <= 0 || ref.Version != uint32(r.Version) || string(ref.Purpose) != r.Purpose || string(ref.Workspace) != r.WorkspaceID {
		return Key{}, fmt.Errorf("keys: record %s disagrees with its key reference", r.ID)
	}
	k := Key{
		ID: r.ID, Purpose: keywrap.Purpose(r.Purpose), Version: uint32(r.Version), Ref: ref, Status: Status(r.Status),
		NotBefore: r.NotBefore, RetireAfter: r.RetireAfter, CreatedAt: r.CreatedAt,
	}
	if len(r.PublicKey) > 0 {
		pk, err := x509.ParsePKIXPublicKey(r.PublicKey)
		if err != nil {
			return Key{}, fmt.Errorf("keys: record %s: public key: %w", r.ID, err)
		}
		k.PublicKey = pk
	}
	return k, nil
}
