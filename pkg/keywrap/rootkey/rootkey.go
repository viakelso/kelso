// Package rootkey is the deployment's root wrapping key (ADR-0046): one key per deployment or cell that wraps the
// workspaces' own keys, which the gateway keeps wrapped in its database (keywrap/envelope). The root key's bytes never
// leave its backend: Root wraps and unwraps by key reference, nothing else.
//
// Backends:
//
//   - the keyring file (Keyring, over keywrap/localfile): the default for self-hosted installs;
//   - a remote KMS (Remote, over a Client): AWS KMS, Google Cloud KMS and Vault/OpenBao transit fit the Client
//     interface; adapters live outside this module so it keeps no cloud SDK dependency. PKCS#11 comes later.
//
// Every backend passes the conformance suite in rootkey/roottest.
package rootkey

import (
	"context"
	"errors"
	"fmt"

	"viakelso.com/kelso/pkg/keywrap"
)

// Ref names one version of the root key in its backend. It is stored next to every workspace key it wraps.
type Ref struct {
	Backend string `json:"backend"` // "localfile", "awskms", "gcpkms", "transit", …
	KeyID   string `json:"key_id"`  // the backend's key name (a keyring key id, a KMS key ARN or resource name)
	Version uint32 `json:"version"` // the backend's key version; 0 when the backend has none it reports
}

// String is a short form for logs and errors; it holds no secret.
func (r Ref) String() string { return fmt.Sprintf("%s:%s:%d", r.Backend, r.KeyID, r.Version) }

// Errors every backend returns (wrapped with %w where useful). They never contain key material.
var (
	ErrNotFound = errors.New("rootkey: root key not found")
	ErrUnwrap   = errors.New("rootkey: unwrap failed") // wrong key, wrong AAD or tampered ciphertext
)

// Root is the deployment's root wrapping key. Implementations are safe for concurrent use.
type Root interface {
	// Current is the version new wraps use. ErrNotFound when there is none yet (Rotate creates the first).
	Current(ctx context.Context) (Ref, error)
	// Rotate makes a new version current. Older versions keep unwrapping until the operator retires them in the
	// backend, after every workspace key has been rewrapped (envelope.Wrapper.RewrapRoot).
	Rotate(ctx context.Context) (Ref, error)
	// Wrap encrypts a 32-byte workspace key under ref, binding aad (the workspace, purpose and version it belongs to).
	Wrap(ctx context.Context, ref Ref, plaintext, aad []byte) ([]byte, error)
	// Unwrap reverses Wrap. A wrong aad, version or a tampered ciphertext is ErrUnwrap.
	Unwrap(ctx context.Context, ref Ref, ciphertext, aad []byte) ([]byte, error)
}

// Keyring is the file backend: the root key is the keyring's PurposeRoot key under keywrap.WorkspaceDeployment, next
// to the gateway identity key. The keyring file (0600, refused otherwise) and its recovery-key export are the only
// places its bytes exist.
type Keyring struct{ kw keywrap.KeyWrapper }

var _ Root = Keyring{}

// FromKeyring returns the file backend over a keyring (keywrap/localfile).
func FromKeyring(kw keywrap.KeyWrapper) Keyring { return Keyring{kw: kw} }

func (k Keyring) ref(r Ref) keywrap.KeyRef {
	return keywrap.KeyRef{Backend: r.Backend, Workspace: keywrap.WorkspaceDeployment, Purpose: keywrap.PurposeRoot, KeyID: r.KeyID, Version: r.Version}
}

func fromKW(r keywrap.KeyRef) Ref { return Ref{Backend: r.Backend, KeyID: r.KeyID, Version: r.Version} }

// Current implements Root.
func (k Keyring) Current(ctx context.Context) (Ref, error) {
	r, err := k.kw.Current(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeRoot)
	if errors.Is(err, keywrap.ErrNotFound) {
		return Ref{}, ErrNotFound
	}
	if err != nil {
		return Ref{}, fmt.Errorf("rootkey: current: %w", err)
	}
	return fromKW(r), nil
}

// Rotate implements Root.
func (k Keyring) Rotate(ctx context.Context) (Ref, error) {
	r, err := k.kw.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeRoot)
	if err != nil {
		return Ref{}, fmt.Errorf("rootkey: rotate: %w", err)
	}
	return fromKW(r), nil
}

// Wrap implements Root.
func (k Keyring) Wrap(ctx context.Context, ref Ref, plaintext, aad []byte) ([]byte, error) {
	w, err := k.kw.Wrap(ctx, k.ref(ref), plaintext, aad)
	if err != nil {
		return nil, fmt.Errorf("rootkey: wrap under %s: %w", ref, err)
	}
	return w.Ciphertext, nil
}

// Unwrap implements Root.
func (k Keyring) Unwrap(ctx context.Context, ref Ref, ciphertext, aad []byte) ([]byte, error) {
	b, err := k.kw.Unwrap(ctx, keywrap.WrappedKey{Ref: k.ref(ref), Ciphertext: ciphertext}, aad)
	if errors.Is(err, keywrap.ErrUnwrap) {
		return nil, fmt.Errorf("%w under %s", ErrUnwrap, ref)
	}
	if errors.Is(err, keywrap.ErrNotFound) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, ref)
	}
	if err != nil {
		return nil, fmt.Errorf("rootkey: unwrap under %s: %w", ref, err)
	}
	return b, nil
}

// Client is what a remote KMS adapter implements: AWS KMS (Encrypt and Decrypt with an encryption context, the AAD
// hex-encoded under one key), Google Cloud KMS (Encrypt and Decrypt with additional authenticated data) and
// Vault/OpenBao transit (encrypt and decrypt with associated_data on an aes256-gcm96 key). The plaintext is a
// 32-byte workspace key; the key material stays in the service.
type Client interface {
	// Backend is the Ref.Backend this client serves ("awskms", "gcpkms", "transit").
	Backend() string
	// KeyID is the key's name in the service (an ARN, a resource name, a transit key name).
	KeyID() string
	// PrimaryVersion is the version Encrypt uses now; RotateKey makes a new one primary and returns it. A service
	// that hides versions (AWS) keeps its own counter of rotations it was asked for.
	PrimaryVersion(ctx context.Context) (uint32, error)
	RotateKey(ctx context.Context) (uint32, error)
	// Encrypt encrypts under the given version (services that always use the primary refuse another one), binding
	// aad; Decrypt reverses it and fails on a different aad.
	Encrypt(ctx context.Context, version uint32, plaintext, aad []byte) ([]byte, error)
	Decrypt(ctx context.Context, version uint32, ciphertext, aad []byte) ([]byte, error)
}

// Remote is a Root over a remote KMS Client.
type Remote struct{ c Client }

var _ Root = Remote{}

// FromClient returns the Root of a remote KMS.
func FromClient(c Client) Remote { return Remote{c: c} }

func (r Remote) check(ref Ref) error {
	if ref.Backend != r.c.Backend() || ref.KeyID != r.c.KeyID() {
		return fmt.Errorf("%w: %s is not this backend's key", ErrNotFound, ref)
	}
	return nil
}

// Current implements Root.
func (r Remote) Current(ctx context.Context) (Ref, error) {
	v, err := r.c.PrimaryVersion(ctx)
	if err != nil {
		return Ref{}, fmt.Errorf("rootkey: %s current: %w", r.c.Backend(), err)
	}
	return Ref{Backend: r.c.Backend(), KeyID: r.c.KeyID(), Version: v}, nil
}

// Rotate implements Root.
func (r Remote) Rotate(ctx context.Context) (Ref, error) {
	v, err := r.c.RotateKey(ctx)
	if err != nil {
		return Ref{}, fmt.Errorf("rootkey: %s rotate: %w", r.c.Backend(), err)
	}
	return Ref{Backend: r.c.Backend(), KeyID: r.c.KeyID(), Version: v}, nil
}

// Wrap implements Root.
func (r Remote) Wrap(ctx context.Context, ref Ref, plaintext, aad []byte) ([]byte, error) {
	if err := r.check(ref); err != nil {
		return nil, err
	}
	b, err := r.c.Encrypt(ctx, ref.Version, plaintext, aad)
	if err != nil {
		return nil, fmt.Errorf("rootkey: %s wrap under %s: %w", r.c.Backend(), ref, err)
	}
	return b, nil
}

// Unwrap implements Root. Any refusal of the service is ErrUnwrap: services don't tell a wrong context from tampering.
func (r Remote) Unwrap(ctx context.Context, ref Ref, ciphertext, aad []byte) ([]byte, error) {
	if err := r.check(ref); err != nil {
		return nil, err
	}
	b, err := r.c.Decrypt(ctx, ref.Version, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("%w under %s", ErrUnwrap, ref)
	}
	return b, nil
}
