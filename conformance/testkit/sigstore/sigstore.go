// Package sigstore is a local stand-in for Sigstore: a test certificate authority
// in Fulcio's place, a test transparency log in Rekor v1's place and a test RFC 3161 timestamp authority. It signs
// the way the release workflow does (cosign sign-blob, GitHub's build provenance attestation) and writes the
// matching trusted root, so the release verifier (pkg/releaseverify) runs end to end without contacting any
// Sigstore service. Its keys live in memory and are gone with it.
package sigstore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"
)

// Media types and kinds written into bundles.
const (
	BundleMediaType      = "application/vnd.dev.sigstore.bundle.v0.3+json"
	TrustedRootMediaType = "application/vnd.dev.sigstore.trustedroot+json;version=0.1"
	InTotoPayloadType    = "application/vnd.in-toto+json"
	// GitHubIssuer is the OIDC issuer of GitHub Actions, which the stand-in's certificates name by default.
	GitHubIssuer = "https://token.actions.githubusercontent.com"
	logOrigin    = "rekor.standin.test - 1"
)

// Fulcio's certificate extensions.
var (
	oidIssuerV1      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidIssuerV2      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidBuildSigner   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 9}
	oidSourceRepoURI = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	oidSourceDigest  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 13}
	oidSourceRef     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 14}
)

// StandIn is one stand-in Sigstore: a CA, a log and a timestamp authority.
type StandIn struct {
	// Now is the clock of every certificate, log entry and timestamp; set it before signing to sign "at" a time.
	Now func() time.Time

	mu       sync.Mutex
	caRoot   *x509.Certificate
	caInter  *x509.Certificate
	caKey    *ecdsa.PrivateKey // the intermediate's
	logKey   *ecdsa.PrivateKey
	logID    [32]byte
	logDER   []byte
	tsaRoot  *x509.Certificate
	tsaLeaf  *x509.Certificate
	tsaKey   *ecdsa.PrivateKey
	leaves   [][]byte // leaf hashes of the log
	created  time.Time
	serialNo int64
}

// New creates a stand-in whose authorities are valid from a year before now on.
func New() (*StandIn, error) {
	s := &StandIn{Now: time.Now, created: time.Now().UTC().Truncate(time.Second)}
	start, end := s.created.AddDate(-1, 0, 0), s.created.AddDate(10, 0, 0)
	rootKey, err := newKey()
	if err != nil {
		return nil, err
	}
	if s.caRoot, err = s.issue(&x509.Certificate{Subject: pkix.Name{CommonName: "stand-in fulcio root"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: start, NotAfter: end}, nil, rootKey, &rootKey.PublicKey); err != nil {
		return nil, err
	}
	if s.caKey, err = newKey(); err != nil {
		return nil, err
	}
	if s.caInter, err = s.issue(&x509.Certificate{Subject: pkix.Name{CommonName: "stand-in fulcio intermediate"}, IsCA: true,
		BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: start, NotAfter: end,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}, s.caRoot, rootKey, &s.caKey.PublicKey); err != nil {
		return nil, err
	}
	if s.logKey, err = newKey(); err != nil {
		return nil, err
	}
	if s.logDER, err = x509.MarshalPKIXPublicKey(&s.logKey.PublicKey); err != nil {
		return nil, err
	}
	s.logID = sha256.Sum256(s.logDER)
	tsaRootKey, err := newKey()
	if err != nil {
		return nil, err
	}
	if s.tsaRoot, err = s.issue(&x509.Certificate{Subject: pkix.Name{CommonName: "stand-in tsa root"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: start, NotAfter: end}, nil, tsaRootKey, &tsaRootKey.PublicKey); err != nil {
		return nil, err
	}
	if s.tsaKey, err = newKey(); err != nil {
		return nil, err
	}
	if s.tsaLeaf, err = s.issue(&x509.Certificate{Subject: pkix.Name{CommonName: "stand-in tsa"}, NotBefore: start, NotAfter: end,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}},
		s.tsaRoot, tsaRootKey, &s.tsaKey.PublicKey); err != nil {
		return nil, err
	}
	// Other entries before ours, so inclusion proofs aren't trivial.
	for i := range 5 {
		s.leaves = append(s.leaves, rfc6962.DefaultHasher.HashLeaf([]byte("earlier entry "+strconv.Itoa(i))))
	}
	return s, nil
}

func newKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }

// issue signs tmpl with key (self-signed when parent is nil).
func (s *StandIn) issue(tmpl, parent *x509.Certificate, key *ecdsa.PrivateKey, pub crypto.PublicKey) (*x509.Certificate, error) {
	s.serialNo++
	tmpl.SerialNumber = big.NewInt(s.serialNo)
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// TrustedRoot is the stand-in's trusted root (trusted_root.json), for the verifier.
func (s *StandIn) TrustedRoot() ([]byte, error) {
	window := map[string]string{"start": s.created.AddDate(-1, 0, 0).Format(time.RFC3339)}
	chain := func(certs ...*x509.Certificate) map[string]any {
		var list []map[string]string
		for _, c := range certs {
			list = append(list, map[string]string{"rawBytes": base64.StdEncoding.EncodeToString(c.Raw)})
		}
		return map[string]any{"certChain": map[string]any{"certificates": list}, "validFor": window}
	}
	root := map[string]any{
		"mediaType": TrustedRootMediaType,
		"tlogs": []any{map[string]any{
			"baseUrl":       "https://rekor.standin.test",
			"hashAlgorithm": "SHA2_256",
			"publicKey": map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(s.logDER),
				"keyDetails": "PKIX_ECDSA_P256_SHA_256", "validFor": window},
			"logId": map[string]string{"keyId": base64.StdEncoding.EncodeToString(s.logID[:])},
		}},
		"certificateAuthorities": []any{chain(s.caInter, s.caRoot)},
		"timestampAuthorities":   []any{chain(s.tsaLeaf, s.tsaRoot)},
		"ctlogs":                 []any{},
	}
	return json.MarshalIndent(root, "", "  ")
}

// Identity is what a signing certificate says about the workflow that asked for it.
type Identity struct {
	SAN              string // the workflow identity URI
	Issuer           string // default GitHubIssuer
	SourceRepository string
	SourceCommit     string
	SourceRef        string
}

// GitHubWorkflow is the identity of a GitHub Actions workflow file of repository (https://github.com/OWNER/REPO)
// run on a tag, as Fulcio certifies it.
func GitHubWorkflow(repository, workflow, tag, commit string) Identity {
	return Identity{SAN: repository + "/" + workflow + "@refs/tags/" + tag, Issuer: GitHubIssuer,
		SourceRepository: repository, SourceCommit: commit, SourceRef: "refs/tags/" + tag}
}

// Options change how a bundle is made, for tests of refusals.
type Options struct {
	// NoTimestamp leaves the RFC 3161 timestamp out.
	NoTimestamp bool
	// TimestampBy has another stand-in's timestamp authority sign the timestamp.
	TimestampBy *StandIn
	// NoInclusionPromise leaves the signed entry timestamp out.
	NoInclusionPromise bool
}

// SignBlob signs artifact as cosign sign-blob --new-bundle-format does and returns the bundle.
func (s *StandIn) SignBlob(artifact []byte, id Identity, o Options) ([]byte, error) {
	key, certDER, err := s.leafCert(id)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(artifact)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]any{"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": map[string]any{
		"data":      map[string]any{"hash": map[string]string{"algorithm": "sha256", "value": hex.EncodeToString(digest[:])}},
		"signature": map[string]any{"content": base64.StdEncoding.EncodeToString(sig), "publicKey": map[string]string{"content": base64.StdEncoding.EncodeToString(pemCert(certDER))}},
	}})
	if err != nil {
		return nil, err
	}
	content := map[string]any{"messageSignature": map[string]any{
		"messageDigest": map[string]string{"algorithm": "SHA2_256", "digest": base64.StdEncoding.EncodeToString(digest[:])},
		"signature":     base64.StdEncoding.EncodeToString(sig),
	}}
	return s.bundle(certDER, sig, "hashedrekord", body, content, o)
}

// SignDSSE signs payload in a DSSE envelope, as GitHub's attestations do, and returns the bundle.
func (s *StandIn) SignDSSE(payloadType string, payload []byte, id Identity, o Options) ([]byte, error) {
	key, certDER, err := s.leafCert(id)
	if err != nil {
		return nil, err
	}
	pae := fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload)
	sum := sha256.Sum256(pae)
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		return nil, err
	}
	payloadSum := sha256.Sum256(payload)
	env := map[string]any{"payload": base64.StdEncoding.EncodeToString(payload), "payloadType": payloadType,
		"signatures": []any{map[string]string{"sig": base64.StdEncoding.EncodeToString(sig), "keyid": ""}}}
	envJSON, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	envSum := sha256.Sum256(envJSON)
	body, err := json.Marshal(map[string]any{"apiVersion": "0.0.1", "kind": "dsse", "spec": map[string]any{
		"envelopeHash": map[string]string{"algorithm": "sha256", "value": hex.EncodeToString(envSum[:])},
		"payloadHash":  map[string]string{"algorithm": "sha256", "value": hex.EncodeToString(payloadSum[:])},
		"signatures": []any{map[string]string{"signature": base64.StdEncoding.EncodeToString(sig),
			"verifier": base64.StdEncoding.EncodeToString(pemCert(certDER))}},
	}})
	if err != nil {
		return nil, err
	}
	return s.bundle(certDER, sig, "dsse", body, map[string]any{"dsseEnvelope": env}, o)
}

// leafCert issues a short-lived signing certificate for an ephemeral key, as Fulcio does.
func (s *StandIn) leafCert(id Identity) (*ecdsa.PrivateKey, []byte, error) {
	if id.Issuer == "" {
		id.Issuer = GitHubIssuer
	}
	san, err := url.Parse(id.SAN)
	if err != nil || id.SAN == "" {
		return nil, nil, errors.New("stand-in: the identity needs a URI")
	}
	key, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	ext := []pkix.Extension{{Id: oidIssuerV1, Value: []byte(id.Issuer)}}
	for _, e := range []struct {
		oid asn1.ObjectIdentifier
		v   string
	}{{oidIssuerV2, id.Issuer}, {oidBuildSigner, id.SAN}, {oidSourceRepoURI, id.SourceRepository},
		{oidSourceDigest, id.SourceCommit}, {oidSourceRef, id.SourceRef}} {
		if e.v == "" {
			continue
		}
		der, err := asn1.MarshalWithParams(e.v, "utf8")
		if err != nil {
			return nil, nil, err
		}
		ext = append(ext, pkix.Extension{Id: e.oid, Value: der})
	}
	now := s.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	cert, err := s.issue(&x509.Certificate{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		URIs: []*url.URL{san}, ExtraExtensions: ext}, s.caInter, s.caKey, &key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	return key, cert.Raw, nil
}

// bundle logs body, timestamps sig and writes the v0.3 bundle.
func (s *StandIn) bundle(certDER, sig []byte, kind string, body []byte, content map[string]any, o Options) ([]byte, error) {
	entry, err := s.logEntry(kind, body, o)
	if err != nil {
		return nil, err
	}
	vm := map[string]any{
		"certificate": map[string]string{"rawBytes": base64.StdEncoding.EncodeToString(certDER)},
		"tlogEntries": []any{entry},
	}
	if !o.NoTimestamp {
		tsa := s
		if o.TimestampBy != nil {
			tsa = o.TimestampBy
		}
		tok, err := tsa.Timestamp(sig)
		if err != nil {
			return nil, err
		}
		vm["timestampVerificationData"] = map[string]any{"rfc3161Timestamps": []any{
			map[string]string{"signedTimestamp": base64.StdEncoding.EncodeToString(tok)}}}
	}
	b := map[string]any{"mediaType": BundleMediaType, "verificationMaterial": vm}
	for k, v := range content {
		b[k] = v
	}
	return json.MarshalIndent(b, "", "  ")
}

// logEntry appends body to the log and returns the bundle's tlog entry with its inclusion proof, checkpoint and
// signed entry timestamp.
func (s *StandIn) logEntry(kind string, body []byte, o Options) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	index := int64(len(s.leaves))
	s.leaves = append(s.leaves, rfc6962.DefaultHasher.HashLeaf(body))
	// One more entry after ours, so the proof has a right side too.
	s.leaves = append(s.leaves, rfc6962.DefaultHasher.HashLeaf([]byte("later entry "+strconv.FormatInt(index, 10))))
	size := int64(len(s.leaves))
	root := treeHash(s.leaves)
	var hashes []string
	for _, h := range inclusionProof(int(index), s.leaves) {
		hashes = append(hashes, base64.StdEncoding.EncodeToString(h))
	}
	text := fmt.Sprintf("%s\n%d\n%s\n", logOrigin, size, base64.StdEncoding.EncodeToString(root))
	sum := sha256.Sum256([]byte(text))
	cpSig, err := ecdsa.SignASN1(rand.Reader, s.logKey, sum[:])
	if err != nil {
		return nil, err
	}
	note := text + "\n— rekor.standin.test " + base64.StdEncoding.EncodeToString(append(append([]byte{}, s.logID[:4]...), cpSig...)) + "\n"
	integrated := s.Now().UTC().Unix()
	entry := map[string]any{
		"logIndex":          strconv.FormatInt(index, 10),
		"logId":             map[string]string{"keyId": base64.StdEncoding.EncodeToString(s.logID[:])},
		"kindVersion":       map[string]string{"kind": kind, "version": "0.0.1"},
		"integratedTime":    strconv.FormatInt(integrated, 10),
		"canonicalizedBody": base64.StdEncoding.EncodeToString(body),
		"inclusionProof": map[string]any{"logIndex": strconv.FormatInt(index, 10),
			"rootHash": base64.StdEncoding.EncodeToString(root), "treeSize": strconv.FormatInt(size, 10),
			"hashes": hashes, "checkpoint": map[string]string{"envelope": note}},
	}
	if !o.NoInclusionPromise {
		payload := fmt.Appendf(nil, `{"body":%q,"integratedTime":%d,"logID":%q,"logIndex":%d}`,
			base64.StdEncoding.EncodeToString(body), integrated, hex.EncodeToString(s.logID[:]), index)
		ps := sha256.Sum256(payload)
		set, err := ecdsa.SignASN1(rand.Reader, s.logKey, ps[:])
		if err != nil {
			return nil, err
		}
		entry["inclusionPromise"] = map[string]string{"signedEntryTimestamp": base64.StdEncoding.EncodeToString(set)}
	}
	return entry, nil
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// treeHash is the RFC 6962 root of leaf hashes.
func treeHash(leaves [][]byte) []byte {
	if len(leaves) == 1 {
		return leaves[0]
	}
	k := split(len(leaves))
	return rfc6962.DefaultHasher.HashChildren(treeHash(leaves[:k]), treeHash(leaves[k:]))
}

// inclusionProof is the RFC 6962 audit path of leaf m, from the bottom up.
func inclusionProof(m int, leaves [][]byte) [][]byte {
	if len(leaves) <= 1 {
		return nil
	}
	k := split(len(leaves))
	if m < k {
		return append(inclusionProof(m, leaves[:k]), treeHash(leaves[k:]))
	}
	return append(inclusionProof(m-k, leaves[k:]), treeHash(leaves[:k]))
}

// split is the largest power of two below n.
func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}
