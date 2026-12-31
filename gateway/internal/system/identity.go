// Package system holds what belongs to the gateway deployment rather than to a request: the gateway identity key
// (ADR-0025) with the TLS binding it signs and its rotation chain, and the discovery document /.well-known/kelso.
//
// The identity key is created once by `kelso-gateway init` (keywrap.PurposeGatewayIdentity under
// keywrap.WorkspaceDeployment) and never rotated by any automatic job: every broker and CLI pins it. The binding lists
// the SPKI hashes the gateway's TLS may present (the current key and optionally the next) and is re-signed daily
// and whenever that set changes. `kelso-gateway identity rotate` is the only rotation: the old key signs a rotation
// statement for the new one, which joins the published chain.
package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/tlog"
)

// Binding timing (ADR-0025: at most 30 days, re-signed daily).
const (
	BindingLifetime = 7 * 24 * time.Hour
	RefreshAfter    = 24 * time.Hour
)

// ErrNoIdentity: the deployment has no identity key; `kelso-gateway init` creates it.
var ErrNoIdentity = errors.New("system: the gateway has no identity key; run kelso-gateway init")

// InitIdentity creates the identity key if the deployment has none and returns its public key; created reports
// whether it was created now. It never replaces an existing key.
func InitIdentity(ctx context.Context, kw keywrap.KeyWrapper) (ed25519.PublicKey, bool, error) {
	ref, err := kw.Current(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity)
	created := false
	if errors.Is(err, keywrap.ErrNotFound) {
		ref, err = kw.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity)
		created = true
	}
	if err != nil {
		return nil, false, fmt.Errorf("system: identity key: %w", err)
	}
	_, pub, err := gatewayid.KeyWrapperSigner(ctx, kw, ref)
	if err != nil {
		return nil, false, err
	}
	return pub, created, nil
}

// ChainFile is the identity chain: the gid of the first identity key and every rotation statement since, oldest
// first. The statements are signed, so the store needs durability, not secrecy.
type ChainFile struct {
	First      []byte   `json:"first,omitempty"` // gid of the first identity key; empty before any rotation
	Statements [][]byte `json:"statements,omitempty"`
}

// Chain stores the ChainFile.
type Chain interface {
	Load() (ChainFile, error)
	Save(ChainFile) error
}

// FileChain is a Chain in a JSON file (mode 0600, replaced atomically).
type FileChain struct{ Path string }

// Load implements Chain; a missing file is an empty chain.
func (f FileChain) Load() (ChainFile, error) {
	var out ChainFile
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return out, fmt.Errorf("system: %s: %w", f.Path, err)
	}
	if len(out.Statements) > gatewayid.MaxChain || (len(out.Statements) > 0 && len(out.First) != sha256.Size) {
		return out, fmt.Errorf("system: %s: malformed identity chain", f.Path)
	}
	return out, nil
}

// Save implements Chain.
func (f FileChain) Save(c ChainFile) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeFile(f.Path, b)
}

// writeFile replaces path atomically with mode 0600.
func writeFile(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// RotateIdentity is `kelso-gateway identity rotate`: a new identity key version, and the rotation statement the
// old key signs for it appended to the chain. Run it only when the old key is not compromised (otherwise every
// broker and CLI re-pins by hand with the new fingerprint). The serving gateway picks the new key up on restart.
func RotateIdentity(ctx context.Context, kw keywrap.KeyWrapper, chain Chain, now time.Time) (ed25519.PublicKey, error) {
	old, err := kw.Current(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoIdentity, err)
	}
	oldSigner, oldPub, err := gatewayid.KeyWrapperSigner(ctx, kw, old)
	if err != nil {
		return nil, err
	}
	cf, err := chain.Load()
	if err != nil {
		return nil, err
	}
	if len(cf.Statements) == 0 {
		cf.First = gatewayid.GID(oldPub)
	} else if err := gatewayid.VerifyChain(cf.First, cf.Statements, oldPub); err != nil {
		return nil, fmt.Errorf("system: the stored identity chain does not end at the current key: %w", err)
	}
	if len(cf.Statements) >= gatewayid.MaxChain {
		return nil, fmt.Errorf("system: the identity chain is full (%d)", gatewayid.MaxChain)
	}
	next, err := kw.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity)
	if err != nil {
		return nil, err
	}
	_, nextPub, err := gatewayid.KeyWrapperSigner(ctx, kw, next)
	if err != nil {
		return nil, err
	}
	stmt, err := gatewayid.SignRotation(ctx, oldSigner, gatewayid.Rotation{V: gatewayid.Version,
		Prev: gatewayid.GID(oldPub), Next: nextPub, Iat: uint64(now.Unix())}) //nolint:gosec // a time after 1970
	if err != nil {
		return nil, err
	}
	cf.Statements = append(cf.Statements, stmt)
	if err := chain.Save(cf); err != nil {
		return nil, fmt.Errorf("system: ALERT: the new identity key is current but its rotation statement was not stored; "+
			"brokers and CLIs will refuse it until it is: %w", err)
	}
	return nextPub, nil
}

// SPKIHash is the SHA-256 of a certificate's SubjectPublicKeyInfo, as a binding lists it.
func SPKIHash(c *x509.Certificate) []byte {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return h[:]
}

// CertFileSPKI reads the leaf certificate of a PEM file and returns its SPKI hash.
func CertFileSPKI(path string) ([]byte, error) {
	b, err := os.ReadFile(path) //nolint:gosec // an operator-given certificate file
	if err != nil {
		return nil, err
	}
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("system: %s holds no certificate", path)
		}
		if blk.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil, fmt.Errorf("system: %s: %w", path, err)
			}
			return SPKIHash(c), nil
		}
	}
}

// BoundKeys is the file `kelso-gateway tls bind` writes: the SPKI hashes the TLS in front of the gateway presents
// (a terminating proxy's current and next key). The serving gateway re-reads it.
type BoundKeys struct{ Path string }

// Load returns the hashes; a missing file is none.
func (k BoundKeys) Load() ([][]byte, error) {
	b, err := os.ReadFile(k.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out [][]byte
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("system: %s: %w", k.Path, err)
	}
	return out, validSPKI(out)
}

// Save replaces the hashes.
func (k BoundKeys) Save(spki [][]byte) error {
	if err := validSPKI(spki); err != nil {
		return err
	}
	b, err := json.Marshal(spki)
	if err != nil {
		return err
	}
	return writeFile(k.Path, b)
}

func validSPKI(spki [][]byte) error {
	if len(spki) > gatewayid.MaxSPKI {
		return fmt.Errorf("system: at most %d TLS keys", gatewayid.MaxSPKI)
	}
	for _, h := range spki {
		if len(h) != sha256.Size {
			return errors.New("system: a TLS key hash is not 32 bytes")
		}
	}
	return nil
}

// Identity is the serving gateway's identity: its key, the chain and the current TLS binding. Safe for concurrent
// use.
type Identity struct {
	signer gatewayid.Signer
	pub    ed25519.PublicKey
	chain  [][]byte
	origin string
	now    func() time.Time

	mu       sync.Mutex
	spki     [][]byte
	binding  []byte
	signedAt time.Time
	// audit caches the last audit keys statement: the key set it lists and its encoding.
	auditFor string
	audit    string
}

// LoadIdentity loads the identity key and checks that the chain leads to it.
func LoadIdentity(ctx context.Context, kw keywrap.KeyWrapper, chain Chain, origin string, clock core.Clock) (*Identity, error) {
	if clock == nil {
		clock = core.SystemClock{}
	}
	o, err := gatewayid.CanonicalOrigin(origin)
	if err != nil {
		return nil, err
	}
	ref, err := kw.Current(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity)
	if errors.Is(err, keywrap.ErrNotFound) {
		return nil, ErrNoIdentity
	}
	if err != nil {
		return nil, err
	}
	s, pub, err := gatewayid.KeyWrapperSigner(ctx, kw, ref)
	if err != nil {
		return nil, err
	}
	cf, err := chain.Load()
	if err != nil {
		return nil, err
	}
	if len(cf.Statements) > 0 {
		if err := gatewayid.VerifyChain(cf.First, cf.Statements, pub); err != nil {
			return nil, fmt.Errorf("system: the identity chain does not lead to the current key: %w", err)
		}
	}
	return &Identity{signer: s, pub: pub, chain: cf.Statements, origin: o, now: clock.Now}, nil
}

// GID is the identity hash brokers and CLIs pin.
func (i *Identity) GID() []byte { return gatewayid.GID(i.pub) }

// Pub is the identity public key.
func (i *Identity) Pub() ed25519.PublicKey { return slices.Clone(i.pub) }

// Bind signs a binding for these TLS keys when they differ from the bound ones or the binding is due (older than
// RefreshAfter, or signed while the clock was ahead). An empty set leaves the gateway without a binding (plain-http development on loopback).
func (i *Identity) Bind(ctx context.Context, spki [][]byte) error {
	if err := validSPKI(spki); err != nil {
		return err
	}
	spki = dedupe(spki)
	now := i.now()
	i.mu.Lock()
	defer i.mu.Unlock()
	// By the wall clock, whose times the binding carries: after the clock was put right, one from before may begin later, or be over.
	age := now.Round(0).Sub(i.signedAt.Round(0))
	if sameSet(spki, i.spki) && i.binding != nil && age >= 0 && age < RefreshAfter {
		return nil
	}
	if len(spki) == 0 {
		i.spki, i.binding = nil, nil
		return nil
	}
	b, err := gatewayid.SignBinding(ctx, i.signer, gatewayid.Binding{V: gatewayid.Version, Origin: i.origin, SPKI: spki,
		Iat: uint64(now.Unix()), Exp: uint64(now.Add(BindingLifetime).Unix())}) //nolint:gosec // times after 1970
	if err != nil {
		return err
	}
	i.spki, i.binding, i.signedAt = spki, b, now
	return nil
}

// AuditKeys returns the audit keys statement (pkg/gatewayid) for the workspace log's origin and pinned keys, base64url,
// signed by the identity key. It is signed again only when the keys change, so discovery doesn't sign per request.
func (i *Identity) AuditKeys(ctx context.Context, log string, pins []tlog.KeyPin) (string, error) {
	keys := make([]gatewayid.AuditKey, 0, len(pins))
	var id strings.Builder
	id.WriteString(log)
	for _, p := range pins {
		keys = append(keys, gatewayid.AuditKey{VKey: p.VKey, From: p.From, Until: p.Until})
		fmt.Fprintf(&id, "\n%s %d %d", p.VKey, p.From, p.Until)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.auditFor == id.String() && i.audit != "" {
		return i.audit, nil
	}
	b, err := gatewayid.SignAuditKeys(ctx, i.signer, gatewayid.AuditKeys{V: gatewayid.Version, Origin: i.origin, Log: log,
		Keys: keys, Iat: uint64(i.now().Unix())}) //nolint:gosec // a time after 1970
	if err != nil {
		return "", err
	}
	i.auditFor, i.audit = id.String(), base64.RawURLEncoding.EncodeToString(b)
	return i.audit, nil
}

// WellKnown is the identity part of /.well-known/kelso.
func (i *Identity) WellKnown() gatewayid.WellKnown {
	i.mu.Lock()
	defer i.mu.Unlock()
	return gatewayid.Discovery{IdentityPub: i.pub, TLSBinding: i.binding, IdentityChain: i.chain}.Encode()
}

func dedupe(in [][]byte) [][]byte {
	var out [][]byte
	for _, h := range in {
		if !slices.ContainsFunc(out, func(x []byte) bool { return bytes.Equal(x, h) }) {
			out = append(out, slices.Clone(h))
		}
	}
	return out
}

func sameSet(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for _, h := range a {
		if !slices.ContainsFunc(b, func(x []byte) bool { return bytes.Equal(x, h) }) {
			return false
		}
	}
	return true
}
