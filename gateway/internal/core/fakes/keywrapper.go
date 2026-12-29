package fakes

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/keywrap"
)

// KeyWrapper is an in-memory keywrap.KeyWrapper. Wrap does not encrypt: it stores the DEK under a random handle
// and returns the handle as the ciphertext, bound to the AAD. Signing keys are real Ed25519 keys, so signatures
// verify. Never use outside tests.
type KeyWrapper struct {
	mu       sync.Mutex
	wrapped  map[string]wrappedEntry
	signers  map[keywrap.KeyRef]ed25519.PrivateKey
	macs     map[keywrap.KeyRef][]byte
	versions map[string]uint32 // workspace/purpose => current version
	disabled map[keywrap.WorkspaceID]bool
}

type wrappedEntry struct {
	dek []byte
	aad []byte
	ref keywrap.KeyRef
}

var _ keywrap.KeyWrapper = (*KeyWrapper)(nil)

// NewKeyWrapper returns an empty fake.
func NewKeyWrapper() *KeyWrapper {
	return &KeyWrapper{
		wrapped:  map[string]wrappedEntry{},
		signers:  map[keywrap.KeyRef]ed25519.PrivateKey{},
		macs:     map[keywrap.KeyRef][]byte{},
		versions: map[string]uint32{},
		disabled: map[keywrap.WorkspaceID]bool{},
	}
}

func (k *KeyWrapper) check(t keywrap.WorkspaceID) error {
	if k.disabled[t] {
		return keywrap.ErrDisabled
	}
	return nil
}

// Wrap implements keywrap.KeyWrapper.
func (k *KeyWrapper) Wrap(_ context.Context, ref keywrap.KeyRef, dek, aad []byte) (keywrap.WrappedKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.check(ref.Workspace); err != nil {
		return keywrap.WrappedKey{}, err
	}
	var h [16]byte
	_, _ = rand.Read(h[:])
	handle := hex.EncodeToString(h[:])
	k.wrapped[handle] = wrappedEntry{dek: append([]byte(nil), dek...), aad: append([]byte(nil), aad...), ref: ref}
	return keywrap.WrappedKey{Ref: ref, Ciphertext: []byte(handle)}, nil
}

// Unwrap implements keywrap.KeyWrapper.
func (k *KeyWrapper) Unwrap(_ context.Context, w keywrap.WrappedKey, aad []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.check(w.Ref.Workspace); err != nil {
		return nil, err
	}
	e, ok := k.wrapped[string(w.Ciphertext)]
	if !ok || e.ref != w.Ref || !hmac.Equal(e.aad, aad) {
		return nil, keywrap.ErrUnwrap
	}
	return append([]byte(nil), e.dek...), nil
}

func (k *KeyWrapper) signer(ref keywrap.KeyRef) ed25519.PrivateKey {
	priv, ok := k.signers[ref]
	if !ok {
		_, priv, _ = ed25519.GenerateKey(rand.Reader)
		k.signers[ref] = priv
	}
	return priv
}

// Sign implements keywrap.KeyWrapper with pure Ed25519.
func (k *KeyWrapper) Sign(_ context.Context, ref keywrap.KeyRef, message []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.check(ref.Workspace); err != nil {
		return nil, err
	}
	return ed25519.Sign(k.signer(ref), message), nil
}

// Public implements keywrap.KeyWrapper.
func (k *KeyWrapper) Public(_ context.Context, ref keywrap.KeyRef) (crypto.PublicKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.signer(ref).Public(), nil
}

// MAC implements keywrap.KeyWrapper with HMAC-SHA-256.
func (k *KeyWrapper) MAC(_ context.Context, ref keywrap.KeyRef, purpose string, data []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.check(ref.Workspace); err != nil {
		return nil, err
	}
	key, ok := k.macs[ref]
	if !ok {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
		k.macs[ref] = key
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(purpose))
	m.Write([]byte{0})
	m.Write(data)
	return m.Sum(nil), nil
}

func (k *KeyWrapper) ref(t keywrap.WorkspaceID, p keywrap.Purpose) keywrap.KeyRef {
	v := k.versions[string(t)+"/"+string(p)]
	if v == 0 {
		v = 1
		k.versions[string(t)+"/"+string(p)] = v
	}
	return keywrap.KeyRef{Backend: "fake", Workspace: t, Purpose: p, KeyID: fmt.Sprintf("%s-%s", t, p), Version: v}
}

// Current implements keywrap.KeyWrapper.
func (k *KeyWrapper) Current(_ context.Context, t keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.check(t); err != nil {
		return keywrap.KeyRef{}, err
	}
	return k.ref(t, p), nil
}

// Rotate implements keywrap.KeyWrapper.
func (k *KeyWrapper) Rotate(_ context.Context, t keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.check(t); err != nil {
		return keywrap.KeyRef{}, err
	}
	k.ref(t, p)
	k.versions[string(t)+"/"+string(p)]++
	return k.ref(t, p), nil
}

// Disable implements keywrap.KeyWrapper.
func (k *KeyWrapper) Disable(_ context.Context, t keywrap.WorkspaceID) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.disabled[t] = true
	return nil
}

// ScheduleDestroy implements keywrap.KeyWrapper (immediately, like a local backend).
func (k *KeyWrapper) ScheduleDestroy(ctx context.Context, t keywrap.WorkspaceID, _ time.Duration) error {
	return k.Disable(ctx, t)
}
