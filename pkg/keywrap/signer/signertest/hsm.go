package signertest

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/signer"
)

// HSM is a test double for a non-exporting signing service: a signer.Client whose private keys are generated inside
// it and kept as opaque crypto.Signer values that nothing outside this type can reach. Neither signer.Client nor HSM
// has a method that returns private key bytes, so a gateway signing through signer.NewRemote(hsm) signs without ever
// holding them: what a KMS, Vault transit or a PKCS#11 token gives a real deployment.
//
// Keys are named per workspace and purpose ("hsm/<workspace>/<purpose>", like a KMS alias), and a key of another
// workspace or purpose is refused, as an adapter must. It counts the signatures it made (Signs).
type HSM struct {
	// Max is MaxMessage (0: no limit).
	Max int

	mu       sync.Mutex
	keys     map[string][]hsmKey // by key name, oldest first
	disabled map[keywrap.WorkspaceID]bool
	signs    int
}

type hsmKey struct {
	version uint32
	priv    crypto.Signer // never leaves HSM
	pub     ed25519.PublicKey
}

var _ signer.Client = (*HSM)(nil)

// NewHSM returns an empty HSM.
func NewHSM() *HSM {
	return &HSM{keys: map[string][]hsmKey{}, disabled: map[keywrap.WorkspaceID]bool{}}
}

// Backend implements signer.Client.
func (h *HSM) Backend() string { return "hsm" }

// MaxMessage implements signer.Client.
func (h *HSM) MaxMessage() int { return h.Max }

// Signs returns how many signatures the HSM made.
func (h *HSM) Signs() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.signs
}

func name(wsp keywrap.WorkspaceID, p keywrap.Purpose) string {
	return "hsm/" + string(wsp) + "/" + string(p)
}

// Latest implements signer.Client.
func (h *HSM) Latest(_ context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (signer.Key, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ks := h.keys[name(wsp, p)]
	if len(ks) == 0 {
		return signer.Key{}, fmt.Errorf("%w: %s", keywrap.ErrNotFound, name(wsp, p))
	}
	return signer.Key{ID: name(wsp, p), Version: ks[len(ks)-1].version}, nil
}

// Create implements signer.Client.
func (h *HSM) Create(_ context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, version uint32) (signer.Key, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.disabled[wsp] {
		return signer.Key{}, keywrap.ErrDisabled
	}
	n := name(wsp, p)
	if ks := h.keys[n]; len(ks) > 0 && ks[len(ks)-1].version >= version {
		return signer.Key{}, errors.New("signertest: version " + strconv.FormatUint(uint64(version), 10) + " is not new")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return signer.Key{}, err
	}
	h.keys[n] = append(h.keys[n], hsmKey{version: version, priv: priv, pub: pub})
	return signer.Key{ID: n, Version: version}, nil
}

func (h *HSM) find(wsp keywrap.WorkspaceID, p keywrap.Purpose, k signer.Key) (hsmKey, error) {
	if k.ID != name(wsp, p) {
		return hsmKey{}, fmt.Errorf("%w: key %s is not the key of %s/%s", keywrap.ErrNotFound, k.ID, wsp, p)
	}
	if h.disabled[wsp] {
		return hsmKey{}, keywrap.ErrDisabled
	}
	for _, x := range h.keys[k.ID] {
		if x.version == k.Version {
			return x, nil
		}
	}
	return hsmKey{}, fmt.Errorf("%w: %s v%d", keywrap.ErrNotFound, k.ID, k.Version)
}

// Sign implements signer.Client: pure Ed25519 inside the HSM.
func (h *HSM) Sign(_ context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, k signer.Key, message []byte) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	x, err := h.find(wsp, p, k)
	if err != nil {
		return nil, err
	}
	sig, err := x.priv.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	h.signs++
	return sig, nil
}

// PublicKey implements signer.Client.
func (h *HSM) PublicKey(_ context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, k signer.Key) (ed25519.PublicKey, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	x, err := h.find(wsp, p, k)
	if err != nil {
		return nil, err
	}
	return x.pub, nil
}

// Disable implements signer.Client.
func (h *HSM) Disable(_ context.Context, wsp keywrap.WorkspaceID) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.disabled[wsp] = true
	return nil
}

// Destroy implements signer.Client: the keys are dropped at once.
func (h *HSM) Destroy(_ context.Context, wsp keywrap.WorkspaceID, _ time.Duration) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.disabled[wsp] = true
	for n := range h.keys {
		if strings.HasPrefix(n, "hsm/"+string(wsp)+"/") {
			delete(h.keys, n)
		}
	}
	return nil
}
