// Package tunnel is the broker's side of the gateway connection (06 Transport, Registration, Messages): join with
// the short authentication string, the ConnectRPC bidirectional tunnel with reconnect and backoff, keyset refresh,
// and certificate renewal. Every connection to the gateway is checked against the pinned gateway identity
// (Gateway, ADR-0025) before anything is sent on it.
package tunnel

import (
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

	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/sas"
)

// Identity is the broker's key pair: the Ed25519 identity key (the broker id, the certificate, receipts and change
// log checkpoints) and the X25519 sealing key credentials are sealed to. Neither key ever leaves the broker host.
type Identity struct {
	Signing ed25519.PrivateKey
	Sealing *ecdh.PrivateKey
}

// identityFile is the on-disk form; the file is mode 0600 inside the 0700 state directory.
type identityFile struct {
	V       int    `json:"v"`
	Signing []byte `json:"ed25519_seed"`
	Sealing []byte `json:"x25519"`
}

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

// LoadIdentity reads an identity file. The error never includes the file's content.
func LoadIdentity(path string) (*Identity, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("tunnel: %s is readable by others (mode %v); chmod 600 it", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator's state directory
	if err != nil {
		return nil, err
	}
	defer clear(b)
	var f identityFile
	if err := json.Unmarshal(b, &f); err != nil || f.V != 1 || len(f.Signing) != ed25519.SeedSize {
		return nil, errors.New("tunnel: identity file is malformed")
	}
	defer clear(f.Signing)
	defer clear(f.Sealing)
	seal, err := ecdh.X25519().NewPrivateKey(f.Sealing)
	if err != nil {
		return nil, errors.New("tunnel: identity file is malformed")
	}
	return &Identity{Signing: ed25519.NewKeyFromSeed(f.Signing), Sealing: seal}, nil
}

// Save writes the identity to path with mode 0600, refusing to overwrite an existing file.
func (id *Identity) Save(path string) error {
	f := identityFile{V: 1, Signing: id.Signing.Seed(), Sealing: id.Sealing.Bytes()}
	b, err := json.Marshal(f)
	clear(f.Signing)
	clear(f.Sealing)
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
	return sas.Derive(id.Public(), id.SealingPublic(), gid, joinTokenID)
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
