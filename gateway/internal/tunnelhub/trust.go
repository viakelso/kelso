package tunnelhub

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
)

// CertLife is the life of a broker client certificate (06 Registration: 24 h, renewed from 12 h before expiry).
const CertLife = 24 * time.Hour

// caLife is the life of the workspace broker CA. Brokers pin it in the trust bundle; replacing it needs a re-join.
const caLife = 10 * 365 * 24 * time.Hour

// DataKeys wraps the DEKs of gateway-held secrets (keys.Manager).
type DataKeys interface {
	NewDEK(ctx context.Context, wsp core.WorkspaceID, aad []byte) ([]byte, keys.Wrapped, error)
	OpenDEK(ctx context.Context, wsp core.WorkspaceID, w keys.Wrapped, aad []byte) ([]byte, error)
}

// GrantKeys are the workspace's grant signing keys (keys.Manager): the keys to publish, and signing with one
// version of them (the active key, or the previous one inside its overlap).
type GrantKeys interface {
	Verifiers(ctx context.Context, wsp core.WorkspaceID, p keywrap.Purpose) ([]keys.Key, error)
	SignWith(ctx context.Context, wsp core.WorkspaceID, p keywrap.Purpose, version uint32, message []byte) ([]byte, keys.Key, error)
}

// ca is a loaded workspace broker CA.
type ca struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
}

func caAAD(wsp core.WorkspaceID) []byte {
	return aead.Frame(string(keywrap.PurposeData), string(wsp), "broker_cas", string(wsp), "key_enc", "1")
}

// trust holds the workspaces' CAs and keysets.
type trust struct {
	tx       Tx
	locators Locators
	data     DataKeys
	grant    GrantKeys
	gid      []byte
	now      func() time.Time

	mu  sync.Mutex
	cas map[core.WorkspaceID]*ca // opened and registered; used only while the stored certificate is the same
	// signers are the CAs that were found registered, by key id. They only save the store a certificate they didn't sign.
	signers map[string]*x509.Certificate
}

// errNoCA is registeredCA's answer for a key id no broker CA in use has.
var errNoCA = errors.New("tunnelhub: no such broker CA")

// maxKeyID bounds a key id a client sends; a CA's here has 20 bytes.
const maxKeyID = 32

func caID(keyID []byte) string { return hex.EncodeToString(keyID) }

// registeredCA returns the broker CA with this subject key id and its workspace. Both sides must agree: the registration
// names the workspace, and the workspace's own record holds that CA. It reads both every time, so a new CA works and a
// removed one doesn't, without a restart.
func (t *trust) registeredCA(ctx context.Context, keyID []byte) (core.WorkspaceID, *x509.Certificate, error) {
	if len(keyID) == 0 || len(keyID) > maxKeyID {
		return "", nil, errNoCA
	}
	wsp, err := t.locators.Locate(ctx, store.LocatorBrokerCA, caID(keyID))
	if errors.Is(err, store.ErrNoLocator) {
		return "", nil, errNoCA
	}
	if err != nil {
		return "", nil, err
	}
	rows, err := t.caRows(ctx, wsp)
	if err != nil {
		return "", nil, err
	}
	if len(rows) != 1 {
		return "", nil, errNoCA
	}
	cert, err := x509.ParseCertificate(rows[0].CertDer)
	if err != nil {
		return "", nil, kelso.Wrap(problem.Internal, err, "")
	}
	if !bytes.Equal(cert.SubjectKeyId, keyID) {
		return "", nil, errNoCA
	}
	return wsp, cert, nil
}

// signerOf returns the registered broker CA the certificate says signed it. That is the client's claim: the caller
// verifies the certificate against the CA. errNoCA also means that the CA is known not to have signed it.
func (t *trust) signerOf(ctx context.Context, leaf *x509.Certificate) (core.WorkspaceID, *x509.Certificate, error) {
	id := caID(leaf.AuthorityKeyId)
	t.mu.Lock()
	known := t.signers[id]
	t.mu.Unlock()
	if known != nil && leaf.CheckSignatureFrom(known) != nil {
		return "", nil, errNoCA
	}
	wsp, cert, err := t.registeredCA(ctx, leaf.AuthorityKeyId)
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case errors.Is(err, errNoCA):
		delete(t.signers, id)
	case err == nil:
		if t.signers == nil {
			t.signers = map[string]*x509.Certificate{}
		}
		t.signers[id] = cert
	}
	return wsp, cert, err
}

// register records which workspace the CA belongs to. A CA registered for another workspace stays there.
func (t *trust) register(ctx context.Context, wsp core.WorkspaceID, cert *x509.Certificate) error {
	id := caID(cert.SubjectKeyId)
	err := t.locators.AddLocator(ctx, store.LocatorBrokerCA, id, wsp, nil)
	if err == nil || !store.IsUniqueViolation(err) {
		return err
	}
	at, err := t.locators.Locate(ctx, store.LocatorBrokerCA, id)
	if err != nil {
		return err
	}
	if at != wsp {
		return errors.New("tunnelhub: the broker CA is registered for another workspace")
	}
	return nil
}

func (t *trust) caRows(ctx context.Context, wsp core.WorkspaceID) ([]store.BrokerCa, error) {
	var rows []store.BrokerCa
	err := t.tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		rows, err = q.BrokerCAGet(ctx, string(wsp))
		return err
	})
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return rows, nil
}

// loadCA returns the workspace's broker CA with its key, creating and registering it on first use.
func (t *trust) loadCA(ctx context.Context, wsp core.WorkspaceID) (*ca, error) {
	row, err := t.caRows(ctx, wsp)
	if err != nil {
		return nil, err
	}
	if len(row) == 0 {
		if err := t.createCA(ctx, wsp); err != nil {
			return nil, err
		}
		if row, err = t.caRows(ctx, wsp); err != nil {
			return nil, err
		}
		if len(row) != 1 {
			return nil, kelso.Wrap(problem.Internal, errors.New("tunnelhub: broker CA"), "")
		}
	}
	t.mu.Lock()
	c := t.cas[wsp]
	t.mu.Unlock()
	if c != nil && bytes.Equal(c.cert.Raw, row[0].CertDer) {
		return c, nil
	}
	if c, err = t.openCA(ctx, wsp, row[0]); err != nil {
		return nil, err
	}
	// After the workspace side, and again after a crash between the two: until then the CA verifies nobody.
	if err := t.register(ctx, wsp, c.cert); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	t.mu.Lock()
	if t.cas == nil {
		t.cas = map[core.WorkspaceID]*ca{}
	}
	t.cas[wsp] = c
	t.mu.Unlock()
	return c, nil
}

func (t *trust) createCA(ctx context.Context, wsp core.WorkspaceID) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	defer clear(priv)
	now := t.now()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "kelso broker CA " + string(wsp)},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(caLife), IsCA: true, BasicConstraintsValid: true,
		MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	aad := caAAD(wsp)
	dek, w, err := t.data.NewDEK(ctx, wsp, aad)
	if err != nil {
		return err
	}
	defer clear(dek)
	ct, err := aead.SealWithKey(dek, priv.Seed(), aad)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return t.tx(ctx, wsp, func(q *store.Queries) error {
		return q.BrokerCAInsert(ctx, store.BrokerCAInsertParams{WorkspaceID: string(wsp), CertDer: der, KeyEnc: ct,
			KeyWdek: w.DEK, KeyKref: w.KeyRef, NotAfter: tmpl.NotAfter, Now: now})
	})
}

func (t *trust) openCA(ctx context.Context, wsp core.WorkspaceID, r store.BrokerCa) (*ca, error) {
	cert, err := x509.ParseCertificate(r.CertDer)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	aad := caAAD(wsp)
	dek, err := t.data.OpenDEK(ctx, wsp, keys.Wrapped{DEK: r.KeyWdek, KeyRef: r.KeyKref}, aad)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	seed, err := aead.OpenWithKey(dek, r.KeyEnc, aad)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, kelso.Wrap(problem.Internal, errors.New("tunnelhub: broker CA key does not open"), "")
	}
	key := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	if !key.Public().(ed25519.PublicKey).Equal(cert.PublicKey) {
		return nil, kelso.Wrap(problem.Internal, errors.New("tunnelhub: broker CA key does not match"), "")
	}
	return &ca{cert: cert, key: key}, nil
}

// issue signs a broker client certificate for a CSR whose key is the broker's identity key: CN is the broker id,
// the key Ed25519, the usage client authentication only.
func (c *ca) issue(csrDER []byte, brk core.BrokerID, identityPub ed25519.PublicKey, now time.Time) ([]byte, time.Time, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil {
		return nil, time.Time{}, kelso.New(problem.InvalidInput, "csr")
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok || !pub.Equal(identityPub) || csr.Subject.CommonName != string(brk) {
		return nil, time.Time{}, kelso.New(problem.InvalidInput, "csr")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, time.Time{}, kelso.Wrap(problem.Internal, err, "")
	}
	notAfter := now.Add(CertLife)
	if notAfter.After(c.cert.NotAfter) {
		notAfter = c.cert.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: serial,
		Subject: pkix.Name{CommonName: string(brk)}, NotBefore: now.Add(-time.Minute), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		c.cert, pub, c.key)
	if err != nil {
		return nil, time.Time{}, kelso.Wrap(problem.Internal, err, "")
	}
	return der, notAfter, nil
}

// keysetSigner signs keysets with one grant key version: the previous key while its overlap lasts, else the active
// key (keyset).
type keysetSigner struct {
	t       *trust
	wsp     core.WorkspaceID
	kid     string
	version uint32
}

func (s keysetSigner) KeyID() string { return s.kid }
func (s keysetSigner) Sign(ctx context.Context, m []byte) ([]byte, error) {
	sig, k, err := s.t.grant.SignWith(ctx, s.wsp, keywrap.PurposeGrantSign, s.version, m)
	if err != nil {
		return nil, err
	}
	if k.ID != s.kid {
		return nil, errors.New("tunnelhub: the grant key changed while signing a keyset")
	}
	return sig, nil
}

// keyset returns the workspace's current signed keyset (06 Gateway keys): the published grant keys, with seq one
// more than the last stored one whenever the keys change. Brokers accept a keyset only from a key they already pin
// (grant.VerifyKeyset), so the keyset that introduces a new key is signed by the previous one: while a rotated-out
// key is inside its overlap, it signs (ADR-0047), and a broker that meets the new kid in a grant fetches a keyset
// it can verify. Otherwise the active key signs. After RotateSigning with RevokePrevious there is no previous key
// left to sign: the new key signs, no broker pins it yet, and every broker re-pins locally, as after any theft of a
// grant key (06 Gateway keys).
func (t *trust) keyset(ctx context.Context, wsp core.WorkspaceID) ([]byte, error) {
	vs, err := t.grant.Verifiers(ctx, wsp, keywrap.PurposeGrantSign)
	if err != nil {
		return nil, err
	}
	var (
		active, previous   string
		activeV, previousV uint32
		now                = t.now()
	)
	ks := grant.Keyset{V: 1, Wsp: string(wsp)}
	for _, k := range vs {
		pub, ok := k.PublicKey.(ed25519.PublicKey)
		if !ok {
			return nil, kelso.Wrap(problem.Internal, fmt.Errorf("tunnelhub: grant key %s is not Ed25519", k.ID), "")
		}
		kk := grant.KeysetKey{Kid: k.ID, Alg: grant.AlgEd25519, Pub: pub, Nbf: unix(k.NotBefore)}
		if k.RetireAfter != nil {
			e := unix(*k.RetireAfter)
			kk.Exp = &e
		}
		ks.Keys = append(ks.Keys, kk)
		switch {
		case k.Status == keys.StatusActive:
			active, activeV = k.ID, k.Version
		case k.Status == keys.StatusRetiring && previous == "" && k.RetireAfter != nil && now.Before(*k.RetireAfter):
			previous, previousV = k.ID, k.Version // Verifiers lists newest first
		}
	}
	if active == "" || len(ks.Keys) == 0 {
		return nil, kelso.Wrap(problem.Internal, errors.New("tunnelhub: no active grant key"), "")
	}
	var latest []store.BrokerKeyset
	if err := t.tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		latest, err = q.KeysetLatest(ctx, string(wsp))
		return err
	}); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if len(latest) == 1 {
		if prev, err := grant.DecodeKeyset(latest[0].Document); err == nil && sameKeys(prev.Keys, ks.Keys) {
			return latest[0].Document, nil
		}
		ks.Seq = uint64(latest[0].Seq) + 1 //nolint:gosec // seq > 0 by the schema
	} else {
		ks.Seq = 1
	}
	ks.Iat = unix(now)
	signer := keysetSigner{t: t, wsp: wsp, kid: active, version: activeV}
	if previous != "" {
		signer.kid, signer.version = previous, previousV
	}
	doc, err := grant.SignKeyset(ctx, signer, ks)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	h := sha256.Sum256(doc)
	err = t.tx(ctx, wsp, func(q *store.Queries) error {
		return q.KeysetInsert(ctx, store.KeysetInsertParams{WorkspaceID: string(wsp), Seq: int64(ks.Seq), Document: doc, //nolint:gosec // small
			DocHash: h[:], Now: now})
	})
	if err != nil {
		// Another instance stored this seq first: use what it stored.
		var again []store.BrokerKeyset
		if terr := t.tx(ctx, wsp, func(q *store.Queries) error {
			var e error
			again, e = q.KeysetLatest(ctx, string(wsp))
			return e
		}); terr == nil && len(again) == 1 && uint64(again[0].Seq) >= ks.Seq { //nolint:gosec // seq > 0
			return again[0].Document, nil
		}
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return doc, nil
}

func sameKeys(a, b []grant.KeysetKey) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.Kid != y.Kid || x.Alg != y.Alg || !bytes.Equal(x.Pub, y.Pub) || x.Nbf != y.Nbf ||
			(x.Exp == nil) != (y.Exp == nil) || (x.Exp != nil && *x.Exp != *y.Exp) {
			return false
		}
	}
	return true
}

func unix(t time.Time) uint64 {
	if t.Unix() < 0 {
		return 0
	}
	return uint64(t.Unix()) //nolint:gosec // checked non-negative above
}

// bundle returns the workspace's trust bundle (grant.cddl trust-bundle) and its hash: what a join token commits to.
func (t *trust) bundle(ctx context.Context, wsp core.WorkspaceID) ([]byte, []byte, error) {
	c, err := t.loadCA(ctx, wsp)
	if err != nil {
		return nil, nil, err
	}
	ks, err := t.keyset(ctx, wsp)
	if err != nil {
		return nil, nil, err
	}
	b, err := grant.EncodeTrustBundle(grant.TrustBundle{V: 1, Wsp: string(wsp), Keyset: ks, BrokerCA: c.cert.Raw,
		GatewayIdentity: t.gid})
	if err != nil {
		return nil, nil, kelso.Wrap(problem.Internal, err, "")
	}
	return b, grant.TrustBundleHash(b), nil
}
