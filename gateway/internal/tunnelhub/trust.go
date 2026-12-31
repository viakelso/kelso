package tunnelhub

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/netip"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/gatewayid"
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
	certLife time.Duration

	mu  sync.Mutex
	cas map[core.WorkspaceID]*ca // opened and registered; used only while the stored certificate is the same
	// signers are the CAs that were found registered, by key id. They save the store a certificate they didn't sign, and
	// tell a broker's handshake from a stranger's (lookups); whether a CA still counts is read each time.
	signers map[string]*x509.Certificate

	known, strangers *lookups
}

func newTrust(cfg Config) *trust {
	t := &trust{tx: cfg.Tx, locators: cfg.Locators, data: cfg.Data, grant: cfg.Grant, gid: cfg.GID, now: cfg.Clock.Now, certLife: cmp.Or(cfg.CertLife, CertLife),
		cas: map[core.WorkspaceID]*ca{}, signers: map[string]*x509.Certificate{}}
	t.known = newLookups(knownLookups, 0, t.readCA)
	t.strangers = newLookups(strangerLookups, strangerQueue, func(ctx context.Context, key string) (foundCA, error) {
		if strings.HasPrefix(key, string(ids.PrefixJoinToken)) { // never a CA's id, which is hex
			wsp, err := t.locators.Locate(ctx, store.LocatorJoinToken, key)
			return foundCA{wsp: wsp}, err
		}
		return t.readCA(ctx, key)
	})
	return t
}

// errNoCA is registeredCA's answer for a key id no broker CA in use has.
var errNoCA = errors.New("tunnelhub: no such broker CA")

// maxKeyID bounds a key id a client sends; a CA's here has 20 bytes.
const maxKeyID = 32

func caID(keyID []byte) string { return hex.EncodeToString(keyID) }

// readCA returns the broker CA with this id and its workspace. Both sides must agree: the registration names the
// workspace, and the workspace's own record holds that CA. It reads both every time, so a new CA works and a removed one
// doesn't, without a restart. Only the lookups call it, which bound how many run.
func (t *trust) readCA(ctx context.Context, id string) (foundCA, error) {
	ca, err := t.readRegistered(ctx, id)
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case errors.Is(err, errNoCA):
		delete(t.signers, id)
	case err == nil:
		t.signers[id] = ca.cert
	}
	return ca, err
}

func (t *trust) readRegistered(ctx context.Context, id string) (foundCA, error) {
	wsp, err := t.locators.Locate(ctx, store.LocatorBrokerCA, id)
	if errors.Is(err, store.ErrNoLocator) {
		return foundCA{}, errNoCA
	}
	if err != nil {
		return foundCA{}, err
	}
	rows, err := t.caRows(ctx, wsp)
	if err != nil {
		return foundCA{}, err
	}
	if len(rows) != 1 {
		return foundCA{}, errNoCA
	}
	cert, err := x509.ParseCertificate(rows[0].CertDer)
	if err != nil {
		return foundCA{}, kelso.Wrap(problem.Internal, err, "")
	}
	if caID(cert.SubjectKeyId) != id {
		return foundCA{}, errNoCA
	}
	return foundCA{wsp: wsp, cert: cert}, nil
}

// learn reads the CAs registered so far, so that after a restart no broker of theirs waits among the strangers. One it
// can't read is looked up when a broker shows a certificate of it.
func (t *trust) learn(ctx context.Context) error {
	registered, err := t.locators.Located(ctx, store.LocatorBrokerCA)
	if err != nil {
		return err
	}
	var failed error
	for _, id := range registered {
		if _, err := t.known.get(ctx, id, id); err != nil && !errors.Is(err, errNoCA) {
			failed = err
		}
	}
	return failed
}

// signerOf returns the registered broker CA the certificate says signed it. That is the client's claim: the caller
// verifies the certificate against the CA. errNoCA also means that the CA is known not to have signed it. from is the
// client's address, which its lookup is counted under when it shows no certificate of a CA known here.
func (t *trust) signerOf(ctx context.Context, leaf *x509.Certificate, from netip.Addr) (foundCA, error) {
	if len(leaf.AuthorityKeyId) == 0 || len(leaf.AuthorityKeyId) > maxKeyID {
		return foundCA{}, errNoCA
	}
	id := caID(leaf.AuthorityKeyId)
	t.mu.Lock()
	signer := t.signers[id]
	t.mu.Unlock()
	if signer == nil {
		return t.strangers.get(ctx, id, core.AddrGroup(from).String())
	}
	if leaf.CheckSignatureFrom(signer) != nil {
		return foundCA{}, errNoCA
	}
	return t.known.get(ctx, id, id)
}

// joinWorkspace returns the workspace of the join token with this id, or store.ErrNoLocator. Anyone can ask for one, so it
// waits among the strangers.
func (t *trust) joinWorkspace(ctx context.Context, id string, from netip.Addr) (core.WorkspaceID, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTime)
	defer cancel()
	found, err := t.strangers.get(ctx, id, core.AddrGroup(from).String())
	return found.wsp, err
}

// register records which workspace the CA belongs to. A CA registered for another workspace stays there.
func (t *trust) register(ctx context.Context, wsp core.WorkspaceID, cert *x509.Certificate) error {
	return locate(ctx, t.locators, store.LocatorBrokerCA, caID(cert.SubjectKeyId), wsp, nil)
}

// locate records the workspace of a credential that may have a locator already, also one that another process adds at the
// same moment. It must name the same workspace.
func locate(ctx context.Context, l Locators, kind store.LocatorKind, id string, wsp core.WorkspaceID, expires *time.Time) error {
	err := l.AddLocator(ctx, kind, id, wsp, expires)
	if err == nil || !store.IsUniqueViolation(err) {
		return err
	}
	at, err := l.Locate(ctx, kind, id)
	if err != nil {
		return err
	}
	if at != wsp {
		return fmt.Errorf("tunnelhub: the %s is registered for another workspace", kind)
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
	return t.useCA(ctx, wsp, row[0])
}

// sameCA is loadCA for a caller that relied on cert already: errNoCA when the workspace's CA is no longer that one. A
// broker whose CA is removed while it renews must not get a certificate of the next one, or make it.
func (t *trust) sameCA(ctx context.Context, wsp core.WorkspaceID, cert *x509.Certificate) (*ca, error) {
	row, err := t.caRows(ctx, wsp)
	if err != nil {
		return nil, err
	}
	if len(row) != 1 || !bytes.Equal(row[0].CertDer, cert.Raw) {
		return nil, errNoCA
	}
	return t.useCA(ctx, wsp, row[0])
}

// useCA opens and registers a CA the store holds.
func (t *trust) useCA(ctx context.Context, wsp core.WorkspaceID, row store.BrokerCa) (*ca, error) {
	t.mu.Lock()
	c := t.cas[wsp]
	t.mu.Unlock()
	if c != nil && bytes.Equal(c.cert.Raw, row.CertDer) {
		return c, nil
	}
	c, err := t.openCA(ctx, wsp, row)
	if err != nil {
		return nil, err
	}
	// After the workspace side, and again after a crash between the two: until then the CA verifies nobody.
	if err := t.register(ctx, wsp, c.cert); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cas[wsp] = c
	t.signers[caID(c.cert.SubjectKeyId)] = c.cert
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
		NotBefore: now.Add(-gatewayid.ClockSkew), NotAfter: now.Add(caLife), IsCA: true, BasicConstraintsValid: true,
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

// validCSR reports whether the CSR is signed by the broker's identity key and names the broker.
func validCSR(csrDER []byte, brk core.BrokerID, identityPub ed25519.PublicKey) bool {
	csr, err := x509.ParseCertificateRequest(csrDER)
	return err == nil && ownsIdentity(csrDER, identityPub) && csr.Subject.CommonName == string(brk)
}

// issue signs a broker client certificate for a CSR whose key is the broker's identity key: CN is the broker id,
// the key Ed25519, the usage client authentication only.
func (c *ca) issue(csrDER []byte, brk core.BrokerID, identityPub ed25519.PublicKey, now time.Time, life time.Duration) ([]byte, time.Time, error) {
	if !validCSR(csrDER, brk, identityPub) {
		return nil, time.Time{}, kelso.New(problem.InvalidInput, "csr")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, time.Time{}, kelso.Wrap(problem.Internal, err, "")
	}
	notAfter := now.Add(life)
	if notAfter.After(c.cert.NotAfter) {
		notAfter = c.cert.NotAfter
	}
	notBefore := now.Add(-gatewayid.ClockSkew)
	if ca := c.cert.NotBefore; ca.After(notBefore) && !ca.After(now) {
		notBefore = ca // a broker checks the chain at its certificate's own beginning
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: serial,
		Subject: pkix.Name{CommonName: string(brk)}, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		c.cert, identityPub, c.key)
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
func (t *trust) keyset(ctx context.Context, wsp core.WorkspaceID) (doc []byte, err error) {
	// Most calls find the current one stored, and need no lock.
	ks, _, err := t.publishedKeys(ctx, wsp)
	if err != nil {
		return nil, err
	}
	latest, err := t.latestKeyset(ctx, wsp)
	if err != nil {
		return nil, err
	}
	if carries(latest, ks) {
		return latest.Document, nil
	}
	err = t.locked(ctx, wsp, func(ctx context.Context) error {
		doc, err = t.nextKeyset(ctx, wsp)
		return err
	})
	return doc, err
}

// locked runs fn in a transaction that holds the lock of the workspace's grant key, which every change of the key takes too. So what
// fn reads of the keys is still so when it stores a keyset.
func (t *trust) locked(ctx context.Context, wsp core.WorkspaceID, fn func(ctx context.Context) error) error {
	return t.tx(ctx, wsp, func(q *store.Queries) error {
		if err := q.LockWorkspaceKeyPurpose(ctx, string(wsp), string(keywrap.PurposeGrantSign)); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		return fn(store.Join(ctx, q))
	})
}

// nextKeyset is keyset inside locked: it stores a new one if the keys aren't those of the last.
func (t *trust) nextKeyset(ctx context.Context, wsp core.WorkspaceID) ([]byte, error) {
	ks, signer, err := t.publishedKeys(ctx, wsp)
	if err != nil {
		return nil, err
	}
	latest, err := t.latestKeyset(ctx, wsp)
	if err != nil {
		return nil, err
	}
	if carries(latest, ks) {
		return latest.Document, nil
	}
	ks.Seq = 1
	if latest != nil {
		ks.Seq = uint64(latest.Seq) + 1 //nolint:gosec // seq > 0 by the schema
	}
	now := t.now()
	ks.Iat = unix(now)
	doc, err := grant.SignKeyset(ctx, signer, ks)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	h := sha256.Sum256(doc)
	if err := t.tx(ctx, wsp, func(q *store.Queries) error {
		return q.KeysetInsert(ctx, store.KeysetInsertParams{WorkspaceID: string(wsp), Seq: int64(ks.Seq), Document: doc, //nolint:gosec // small
			DocHash: h[:], Now: now})
	}); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return doc, nil
}

func (t *trust) latestKeyset(ctx context.Context, wsp core.WorkspaceID) (*store.BrokerKeyset, error) {
	var latest []store.BrokerKeyset
	if err := t.tx(ctx, wsp, func(q *store.Queries) (err error) {
		latest, err = q.KeysetLatest(ctx, string(wsp))
		return err
	}); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if len(latest) == 0 {
		return nil, nil //nolint:nilnil // none yet
	}
	return &latest[0], nil
}

// carries reports whether the stored keyset has exactly the keys of ks.
func carries(stored *store.BrokerKeyset, ks grant.Keyset) bool {
	if stored == nil {
		return false
	}
	prev, err := grant.DecodeKeyset(stored.Document)
	return err == nil && sameKeys(prev.Keys, ks.Keys)
}

// publishedKeys returns the keys that a keyset has now, and what signs it (keyset).
func (t *trust) publishedKeys(ctx context.Context, wsp core.WorkspaceID) (grant.Keyset, keysetSigner, error) {
	vs, err := t.grant.Verifiers(ctx, wsp, keywrap.PurposeGrantSign)
	if err != nil {
		return grant.Keyset{}, keysetSigner{}, err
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
			return grant.Keyset{}, keysetSigner{}, kelso.Wrap(problem.Internal, fmt.Errorf("tunnelhub: grant key %s is not Ed25519", k.ID), "")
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
		return grant.Keyset{}, keysetSigner{}, kelso.Wrap(problem.Internal, errors.New("tunnelhub: no active grant key"), "")
	}
	signer := keysetSigner{t: t, wsp: wsp, kid: active, version: activeV}
	if previous != "" {
		signer.kid, signer.version = previous, previousV
	}
	return ks, signer, nil
}

// keysetsSince returns what a broker that has the keyset seq needs to reach the current one: every later keyset, oldest first,
// each signed by a key that an earlier one brought. A broker that has the newest, or says none (seq 0), gets the current one.
func (t *trust) keysetsSince(ctx context.Context, wsp core.WorkspaceID, seq uint64) ([][]byte, error) {
	latest, err := t.keyset(ctx, wsp)
	if err != nil || seq == 0 || seq > math.MaxInt64 {
		return [][]byte{latest}, err
	}
	var docs [][]byte
	if err := t.tx(ctx, wsp, func(q *store.Queries) (err error) {
		docs, err = q.KeysetsAfter(ctx, string(wsp), int64(seq)) //nolint:gosec // checked above
		return err
	}); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if len(docs) == 0 {
		return [][]byte{latest}, nil
	}
	return docs, nil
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

// bundle returns the workspace's trust bundle (grant.cddl trust-bundle), its hash, which is what a join token commits to,
// and the broker CA in it.
func (t *trust) bundle(ctx context.Context, wsp core.WorkspaceID) ([]byte, []byte, *x509.Certificate, error) {
	c, err := t.loadCA(ctx, wsp)
	if err != nil {
		return nil, nil, nil, err
	}
	ks, err := t.keyset(ctx, wsp)
	if err != nil {
		return nil, nil, nil, err
	}
	b, err := grant.EncodeTrustBundle(grant.TrustBundle{V: 1, Wsp: string(wsp), Keyset: ks, BrokerCA: c.cert.Raw,
		GatewayIdentity: t.gid})
	if err != nil {
		return nil, nil, nil, kelso.Wrap(problem.Internal, err, "")
	}
	return b, grant.TrustBundleHash(b), c.cert, nil
}
