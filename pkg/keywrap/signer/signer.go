// Package signer holds the signing backends of ADR-0047: keywrap.Signer implementations that sign by key reference.
//
//   - The file backend is the default and needs nothing from this package: every keywrap.KeyWrapper is a Signer. On a
//     gateway that is envelope.Split, so workspace signing keys are kept in the database wrapped by the root key and
//     the deployment's identity key is kept in the keyring file. The private key is in this process's memory while
//     it signs.
//   - Remote is a Signer over a Client: a service that creates, keeps and uses the private key and never returns it
//     (AWS KMS, Google Cloud KMS, Vault/OpenBao transit, a PKCS#11 token). Adapters live outside the pkg module, so it
//     takes on no cloud SDK; each passes signertest.Run against its service or an emulator before it ships.
//   - Mux routes by KeyRef.Backend, so the versions of one purpose may sit in different backends (a workspace moved
//     to a KMS keeps verifying what its file keys signed), and creates new keys in one chosen backend.
//
// Every backend signs pure Ed25519 over the message (RFC 8032), never a digest: COSE alg -19 and C2SP signed notes
// verify nothing else.
package signer

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/keywrap"
)

// AlgEd25519 is the one signing algorithm every backend must offer for the gateway's purposes (pure EdDSA).
const AlgEd25519 = "Ed25519"

// Key names one key version in a remote service.
type Key struct {
	ID      string // the service's key name (an ARN, a resource name, a transit key name, a PKCS#11 label)
	Version uint32 // kelso's version number for this purpose; Rotate numbers it, the client stores it with the key
}

// Client is what an adapter for a non-exporting signing service implements. It never returns private key bytes and
// the interface has no method that could. Each key is bound to one workspace and purpose (a KMS alias or tag, a
// Cloud KMS key name, a transit key name): the adapter refuses a Key that is not the workspace's and purpose's.
type Client interface {
	// Backend is the KeyRef.Backend this client serves ("awskms", "gcpkms", "transit", "pkcs11").
	Backend() string
	// MaxMessage is the longest message the service signs whole (AWS KMS: 4096 bytes in RAW mode); 0 for no limit.
	MaxMessage() int
	// Latest returns the newest key version of the workspace and purpose; keywrap.ErrNotFound if there is none.
	Latest(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (Key, error)
	// Create makes a new non-exportable Ed25519 key version of the workspace and purpose with kelso version
	// version (a new KMS key under the purpose's alias, a new Cloud KMS key version, transit rotate).
	Create(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, version uint32) (Key, error)
	// Sign signs message whole, pure Ed25519 (AWS: ED25519_SHA_512 with MessageType RAW; Cloud KMS:
	// EC_SIGN_ED25519 with data; transit: sign on an ed25519 key; PKCS#11: CKM_EDDSA without parameters).
	Sign(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, k Key, message []byte) ([]byte, error)
	// PublicKey returns the version's public key.
	PublicKey(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, k Key) (ed25519.PublicKey, error)
	// Disable makes every key of the workspace unusable at once; Destroy schedules their deletion after the
	// service's waiting period (at least after).
	Disable(ctx context.Context, wsp keywrap.WorkspaceID) error
	Destroy(ctx context.Context, wsp keywrap.WorkspaceID, after time.Duration) error
}

// ErrTooLong is returned for a message longer than the backend signs whole.
var ErrTooLong = errors.New("signer: message too long for this signing backend")

// ErrBadSignature is returned when a backend returns a signature that does not verify under its own public key.
var ErrBadSignature = errors.New("signer: the backend returned a signature that does not verify")

// AboveRotator is implemented by signers that can number a new version above a floor: Mux uses it so the versions
// of one purpose keep rising when new keys move to another backend (keys.Manager records refuse a version that is
// not above every recorded one).
type AboveRotator interface {
	RotateAbove(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, floor uint32) (keywrap.KeyRef, error)
}

// MaxCachedPublicKeys bounds Remote's cache of public keys. A gateway signs with a few versions per workspace and
// purpose; a cell with many workspaces would otherwise grow the cache by every version it ever signed with. When it is
// full, entries are dropped at random: a dropped version costs one more public-key call.
const MaxCachedPublicKeys = 4096

// Remote is a keywrap.Signer over a Client. It holds no private key: it checks references, verifies every signature
// the service returns against the version's public key (cached, at most MaxCachedPublicKeys; a version's public key
// never changes) and maps errors. It is safe for concurrent use.
type Remote struct {
	c    Client
	mu   sync.Mutex
	pubs map[keywrap.KeyRef]ed25519.PublicKey
}

var (
	_ keywrap.Signer = (*Remote)(nil)
	_ AboveRotator   = (*Remote)(nil)
)

// NewRemote returns the Signer of a remote service.
func NewRemote(c Client) *Remote { return &Remote{c: c, pubs: map[keywrap.KeyRef]ed25519.PublicKey{}} }

// Backend is the KeyRef.Backend of the service.
func (r *Remote) Backend() string { return r.c.Backend() }

func (r *Remote) check(ref keywrap.KeyRef) error {
	switch {
	case ref.Backend != r.c.Backend():
		return fmt.Errorf("%w: backend %q", keywrap.ErrUnsupported, ref.Backend)
	case !keywrap.Signing(ref.Purpose):
		return fmt.Errorf("%w: purpose %q is not a signing purpose", keywrap.ErrUnsupported, ref.Purpose)
	case ref.Workspace == "" || ref.KeyID == "" || ref.Version == 0:
		return fmt.Errorf("%w: incomplete key reference", keywrap.ErrNotFound)
	}
	return nil
}

func (r *Remote) ref(wsp keywrap.WorkspaceID, p keywrap.Purpose, k Key) keywrap.KeyRef {
	return keywrap.KeyRef{Backend: r.c.Backend(), Workspace: wsp, Purpose: p, KeyID: k.ID, Version: k.Version}
}

// Sign implements keywrap.Signer.
func (r *Remote) Sign(ctx context.Context, ref keywrap.KeyRef, message []byte) ([]byte, error) {
	if err := r.check(ref); err != nil {
		return nil, err
	}
	if n := r.c.MaxMessage(); n > 0 && len(message) > n {
		return nil, fmt.Errorf("%w: %d bytes, %s signs at most %d", ErrTooLong, len(message), r.c.Backend(), n)
	}
	pub, err := r.public(ctx, ref)
	if err != nil {
		return nil, err
	}
	sig, err := r.c.Sign(ctx, ref.Workspace, ref.Purpose, Key{ID: ref.KeyID, Version: ref.Version}, message)
	if err != nil {
		return nil, fmt.Errorf("signer: %s sign with %s v%d: %w", r.c.Backend(), ref.Purpose, ref.Version, err)
	}
	if !ed25519.Verify(pub, message, sig) {
		return nil, ErrBadSignature
	}
	return sig, nil
}

// Public implements keywrap.Signer.
func (r *Remote) Public(ctx context.Context, ref keywrap.KeyRef) (crypto.PublicKey, error) {
	if err := r.check(ref); err != nil {
		return nil, err
	}
	return r.public(ctx, ref)
}

func (r *Remote) public(ctx context.Context, ref keywrap.KeyRef) (ed25519.PublicKey, error) {
	r.mu.Lock()
	pub, ok := r.pubs[ref]
	r.mu.Unlock()
	if ok {
		return pub, nil
	}
	pub, err := r.c.PublicKey(ctx, ref.Workspace, ref.Purpose, Key{ID: ref.KeyID, Version: ref.Version})
	if err != nil {
		return nil, fmt.Errorf("signer: %s public key of %s v%d: %w", r.c.Backend(), ref.Purpose, ref.Version, err)
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("signer: %s public key of %s v%d is not Ed25519", r.c.Backend(), ref.Purpose, ref.Version)
	}
	r.mu.Lock()
	if _, ok := r.pubs[ref]; !ok && len(r.pubs) >= MaxCachedPublicKeys {
		for old := range r.pubs { // map order is random: drop one arbitrary entry
			delete(r.pubs, old)
			break
		}
	}
	r.pubs[ref] = pub
	r.mu.Unlock()
	return pub, nil
}

// Current implements keywrap.Signer.
func (r *Remote) Current(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	if !keywrap.Signing(p) {
		return keywrap.KeyRef{}, fmt.Errorf("%w: purpose %q", keywrap.ErrUnsupported, p)
	}
	k, err := r.c.Latest(ctx, wsp, p)
	if err != nil {
		return keywrap.KeyRef{}, err
	}
	return r.ref(wsp, p, k), nil
}

// Rotate implements keywrap.Signer: a new version, one above the service's newest.
func (r *Remote) Rotate(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	return r.RotateAbove(ctx, wsp, p, 0)
}

// RotateAbove implements AboveRotator: a new version above both the service's newest and floor.
func (r *Remote) RotateAbove(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, floor uint32) (keywrap.KeyRef, error) {
	if !keywrap.Signing(p) || wsp == "" {
		return keywrap.KeyRef{}, fmt.Errorf("%w: purpose %q", keywrap.ErrUnsupported, p)
	}
	v := floor
	switch k, err := r.c.Latest(ctx, wsp, p); {
	case err == nil:
		v = max(v, k.Version)
	case !errors.Is(err, keywrap.ErrNotFound):
		return keywrap.KeyRef{}, err
	}
	k, err := r.c.Create(ctx, wsp, p, v+1)
	if err != nil {
		return keywrap.KeyRef{}, fmt.Errorf("signer: %s create %s: %w", r.c.Backend(), p, err)
	}
	if k.Version != v+1 || k.ID == "" {
		return keywrap.KeyRef{}, fmt.Errorf("signer: %s created %s version %d, not %d", r.c.Backend(), p, k.Version, v+1)
	}
	return r.ref(wsp, p, k), nil
}

// Disable implements keywrap.Signer. The deployment's keys are never disabled through a workspace path.
func (r *Remote) Disable(ctx context.Context, wsp keywrap.WorkspaceID) error {
	if wsp == keywrap.WorkspaceDeployment {
		return fmt.Errorf("%w: deployment keys are never disabled here", keywrap.ErrUnsupported)
	}
	r.forget(wsp)
	return r.c.Disable(ctx, wsp)
}

// ScheduleDestroy implements keywrap.Signer.
func (r *Remote) ScheduleDestroy(ctx context.Context, wsp keywrap.WorkspaceID, after time.Duration) error {
	if wsp == keywrap.WorkspaceDeployment {
		return fmt.Errorf("%w: deployment keys are never destroyed here", keywrap.ErrUnsupported)
	}
	r.forget(wsp)
	return r.c.Destroy(ctx, wsp, after)
}

func (r *Remote) forget(wsp keywrap.WorkspaceID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for ref := range r.pubs {
		if ref.Workspace == wsp {
			delete(r.pubs, ref)
		}
	}
}
