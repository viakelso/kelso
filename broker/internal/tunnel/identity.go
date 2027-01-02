// Package tunnel is the broker's side of the gateway connection (06 Transport, Registration, Messages): join with
// the short authentication string, the ConnectRPC bidirectional tunnel with reconnect and backoff, keyset refresh,
// and certificate renewal. Every connection to the gateway is checked against the pinned gateway identity
// (Gateway, ADR-0025) before anything is sent on it.
package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/sas"
)

// Identity is the broker's key pair: the Ed25519 identity key (the broker id, the certificate, receipts and change
// log checkpoints) and the X25519 sealing key credentials are sealed to. Neither key ever leaves the broker host.
type Identity struct {
	Signing ed25519.PrivateKey
	Sealing *ecdh.PrivateKey
}

// PublicIdentity is the public half: what a command needs that only says who the broker is.
type PublicIdentity struct {
	signing ed25519.PublicKey
	sealing []byte
}

// identityFile is the on-disk form; the file is mode 0600 inside the 0700 state directory. It has either the private keys or,
// where a key service seals the keyring, Wrapped: each of the two under a key of that keyring. The public keys then lie
// beside it, so that who the broker is can be said without the key service.
type identityFile struct {
	V          int          `json:"v"`
	Signing    []byte       `json:"ed25519_seed,omitempty"`
	Sealing    []byte       `json:"x25519,omitempty"`
	SigningPub []byte       `json:"ed25519_pub,omitempty"`
	SealingPub []byte       `json:"x25519_pub,omitempty"`
	Wrapped    *wrappedKeys `json:"wrapped,omitempty"`
}

type wrappedKeys struct {
	Signing keywrap.WrappedKey `json:"ed25519_seed_wrapped"`
	Sealing keywrap.WrappedKey `json:"x25519_wrapped"`
}

var errIdentityFile = errors.New("tunnel: identity file is malformed")

// NewIdentity generates a fresh identity.
func NewIdentity() (*Identity, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	seal, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{Signing: priv, Sealing: seal}, nil
}

// LoadIdentity reads an identity file whose keys aren't wrapped. The error never includes the file's content.
func LoadIdentity(path string) (*Identity, error) {
	return OpenIdentity(context.Background(), path, nil)
}

// OpenIdentity reads an identity file. kw opens one whose keys are wrapped, and isn't used for another.
func OpenIdentity(ctx context.Context, path string, kw keywrap.KeyWrapper) (*Identity, error) {
	f, err := readIdentity(path)
	if err != nil {
		return nil, err
	}
	defer func() { clear(f.Signing); clear(f.Sealing) }()
	if f.Wrapped == nil {
		return f.identity()
	}
	if kw == nil {
		return nil, errors.New("tunnel: the identity file is sealed, and the keyring that opens it isn't there")
	}
	pub := f.public()
	signing, err := kw.Unwrap(ctx, f.Wrapped.Signing, pub.aad("signing"))
	if err != nil {
		return nil, openError(err)
	}
	defer clear(signing)
	sealing, err := kw.Unwrap(ctx, f.Wrapped.Sealing, pub.aad("sealing"))
	if err != nil {
		return nil, openError(err)
	}
	defer clear(sealing)
	id, err := identityFile{Signing: signing, Sealing: sealing}.identity()
	if err != nil {
		return nil, err
	}
	if got := id.PublicIdentity(); !got.signing.Equal(pub.signing) || !bytes.Equal(got.sealing, pub.sealing) {
		return nil, errIdentityFile
	}
	return id, nil
}

func openError(err error) error {
	if errors.Is(err, keywrap.ErrNotFound) {
		return fmt.Errorf("tunnel: this keyring doesn't have the key of the sealed identity file, so it is older or another broker's: "+
			"bring back the keyring saved after keys seal: %w", err)
	}
	return fmt.Errorf("tunnel: open the sealed identity: %w", err)
}

// LoadPublicIdentity reads who a broker is. It needs no key, also when the private keys are wrapped.
func LoadPublicIdentity(path string) (PublicIdentity, error) {
	f, err := readIdentity(path)
	if err != nil {
		return PublicIdentity{}, err
	}
	if f.Wrapped != nil {
		return f.public(), nil
	}
	defer func() { clear(f.Signing); clear(f.Sealing) }()
	id, err := f.identity()
	if err != nil {
		return PublicIdentity{}, err
	}
	return id.PublicIdentity(), nil
}

func readIdentity(path string) (identityFile, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return identityFile{}, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return identityFile{}, fmt.Errorf("tunnel: %s is readable by others (mode %v); chmod 600 it", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator's state directory
	if err != nil {
		return identityFile{}, err
	}
	defer clear(b)
	var f identityFile
	if err := json.Unmarshal(b, &f); err != nil || f.V != 1 {
		return identityFile{}, errIdentityFile
	}
	private, public := len(f.Signing)+len(f.Sealing) > 0, len(f.SigningPub) == ed25519.PublicKeySize && len(f.SealingPub) == 32
	if f.Wrapped != nil && (private || !public) {
		return identityFile{}, errIdentityFile
	}
	return f, nil
}

func (f identityFile) identity() (*Identity, error) {
	if len(f.Signing) != ed25519.SeedSize {
		return nil, errIdentityFile
	}
	seal, err := ecdh.X25519().NewPrivateKey(f.Sealing)
	if err != nil {
		return nil, errIdentityFile
	}
	return &Identity{Signing: ed25519.NewKeyFromSeed(f.Signing), Sealing: seal}, nil
}

func (f identityFile) public() PublicIdentity {
	return PublicIdentity{signing: f.SigningPub, sealing: f.SealingPub}
}

// aad binds a wrapped key to its use and to the broker that it is of.
func (p PublicIdentity) aad(use string) []byte {
	return slices.Concat([]byte("kelso broker identity v1 "+use+"\x00"), p.signing, p.sealing)
}

// Save writes the identity to path with mode 0600, refusing to overwrite an existing file. With kw its private keys are
// wrapped.
func (id *Identity) Save(ctx context.Context, path string, kw keywrap.KeyWrapper) error {
	signing, sealing := id.Signing.Seed(), id.Sealing.Bytes()
	defer func() { clear(signing); clear(sealing) }()
	f := identityFile{V: 1}
	if kw == nil {
		f.Signing, f.Sealing = signing, sealing
	} else {
		ref, err := kw.Current(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeBrokerIdentity)
		if errors.Is(err, keywrap.ErrNotFound) {
			ref, err = kw.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeBrokerIdentity)
		}
		if err != nil {
			return fmt.Errorf("tunnel: the key for the broker's identity: %w", err)
		}
		pub := id.PublicIdentity()
		var w wrappedKeys
		if w.Signing, err = kw.Wrap(ctx, ref, signing, pub.aad("signing")); err == nil {
			w.Sealing, err = kw.Wrap(ctx, ref, sealing, pub.aad("sealing"))
		}
		if err != nil {
			return fmt.Errorf("tunnel: seal the broker's identity: %w", err)
		}
		f.SigningPub, f.SealingPub, f.Wrapped = pub.signing, pub.sealing, &w
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	defer clear(b)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: operator path
	if err != nil {
		return err
	}
	if _, err := fh.Write(b); err != nil {
		_ = fh.Close()
		return err
	}
	if err := fh.Sync(); err != nil {
		_ = fh.Close()
		return err
	}
	return fh.Close()
}

// SealIdentityFile wraps the private keys of an identity file, and leaves one alone whose keys are wrapped; changed says which.
// A crash leaves the old file or the new one.
func SealIdentityFile(ctx context.Context, path string, kw keywrap.KeyWrapper) (changed bool, err error) {
	return rewriteIdentity(ctx, path, kw, true)
}

// UnsealIdentityFile is the way back: afterwards the file opens without the keyring.
func UnsealIdentityFile(ctx context.Context, path string, kw keywrap.KeyWrapper) (changed bool, err error) {
	return rewriteIdentity(ctx, path, kw, false)
}

func rewriteIdentity(ctx context.Context, path string, kw keywrap.KeyWrapper, wrap bool) (bool, error) {
	// What a crash left, which can hold the keys in the clear: it goes also where nothing else is to be done.
	tmp := path + ".new"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	f, err := readIdentity(path)
	if err != nil {
		return false, err
	}
	clear(f.Signing)
	clear(f.Sealing)
	if (f.Wrapped != nil) == wrap {
		return false, nil
	}
	id, err := OpenIdentity(ctx, path, kw)
	if err != nil {
		return false, err
	}
	with := kw
	if !wrap {
		with = nil
	}
	if err := id.Save(ctx, tmp, with); err != nil {
		return false, errors.Join(err, removeIfThere(tmp))
	}
	// It replaces the only copy, so it has to open first.
	if again, err := OpenIdentity(ctx, tmp, with); err != nil || !again.Signing.Equal(id.Signing) || !again.Sealing.Equal(id.Sealing) {
		return false, errors.Join(errors.New("tunnel: the new identity file doesn't open, and the old one is as it was"), err, removeIfThere(tmp))
	}
	if err := os.Rename(tmp, path); err != nil {
		return false, errors.Join(err, removeIfThere(tmp))
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return true, err
	}
	return true, errors.Join(d.Sync(), d.Close())
}

func removeIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// PublicIdentity returns the public half.
func (id *Identity) PublicIdentity() PublicIdentity {
	return PublicIdentity{signing: id.Public(), sealing: id.SealingPublic()}
}

// BrokerID returns brk_… derived from the identity key.
func (p PublicIdentity) BrokerID() string { return grant.BrokerID(p.signing) }

// SAS returns the short authentication string the operator compares with the admin UI.
func (p PublicIdentity) SAS(gid []byte, joinTokenID string) (string, error) {
	return sas.Derive(p.signing, p.sealing, gid, joinTokenID)
}

// Public returns the identity public key.
func (id *Identity) Public() ed25519.PublicKey { return id.Signing.Public().(ed25519.PublicKey) }

// SealingPublic returns the X25519 sealing public key.
func (id *Identity) SealingPublic() []byte { return id.Sealing.PublicKey().Bytes() }

// BrokerID returns brk_… derived from the identity key.
func (id *Identity) BrokerID() string { return grant.BrokerID(id.Public()) }

// Signer returns a COSE signer with the identity key (key id = broker id), for receipts and checkpoints.
func (id *Identity) Signer() grant.Signer {
	return cose.Ed25519Signer{Kid: id.BrokerID(), Priv: id.Signing}
}

// SealingSignature signs the sealing public key with the identity key (RegisterRequest.sealing_pub_sig).
func (id *Identity) SealingSignature() []byte {
	return ed25519.Sign(id.Signing, sas.SealingKeyMessage(id.SealingPublic()))
}

// SAS returns the short authentication string the operator compares with the admin UI.
func (id *Identity) SAS(gid []byte, joinTokenID string) (string, error) {
	return id.PublicIdentity().SAS(gid, joinTokenID)
}

// CSR returns a PKCS#10 request (DER) for the broker certificate, CN = broker id, signed with the identity key.
func (id *Identity) CSR() ([]byte, error) {
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: id.BrokerID()},
	}, id.Signing)
}

// TLSCertificate pairs a certificate the gateway issued (DER) with the identity key after checking it is for this
// key and this broker.
func (id *Identity) TLSCertificate(der []byte) (*tls.Certificate, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("tunnel: broker certificate: %w", err)
	}
	pub, ok := c.PublicKey.(ed25519.PublicKey)
	if !ok || !pub.Equal(id.Public()) {
		return nil, errors.New("tunnel: the broker certificate is not for this broker's identity key")
	}
	if c.Subject.CommonName != id.BrokerID() {
		return nil, errors.New("tunnel: the broker certificate names another broker")
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: id.Signing, Leaf: c}, nil
}
