package releaseverify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"
)

// BundleMediaType is the only Sigstore bundle version accepted: v0.3, whose verification material is a single
// certificate (what cosign's --new-bundle-format and GitHub's attestations write).
const BundleMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"

// MaxBundleSize bounds a bundle; a real one is a few kilobytes.
const MaxBundleSize = 1 << 20

// InTotoPayloadType is the DSSE payload type of an in-toto statement.
const InTotoPayloadType = "application/vnd.in-toto+json"

// Fulcio certificate extensions (github.com/sigstore/fulcio, docs/oid-info.md).
var (
	oidIssuerV1        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidIssuerV2        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidSourceRepoURI   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	oidSourceRepoDigst = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 13}
	oidSourceRepoRef   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 14}
)

// Identity is the signer a bundle's certificate must name. SAN and Issuer are required; the source fields are
// checked when set.
type Identity struct {
	// SAN is the certificate's one URI subject alternative name: for GitHub Actions, the workflow file at its ref
	// (https://github.com/OWNER/REPO/.github/workflows/FILE@refs/tags/vX.Y.Z).
	SAN string
	// Issuer is the OIDC issuer (https://token.actions.githubusercontent.com).
	Issuer string
	// SourceRepository, SourceCommit and SourceRef are the repository URL, the 40-hex commit and the ref the
	// workflow ran on.
	SourceRepository string
	SourceCommit     string
	SourceRef        string
}

// BundleOptions say which timestamps count.
type BundleOptions struct {
	// RequireRFC3161 refuses a bundle without a verified RFC 3161 timestamp. Otherwise the integrated time of a
	// Rekor v1 entry, proven by the log's signed entry timestamp, counts too.
	RequireRFC3161 bool
}

// Verified is what a bundle proved.
type Verified struct {
	// Time is the verified signed time: the earliest RFC 3161 timestamp, or (when none is required and there is
	// none) the Rekor v1 integrated time. The signing certificate was valid then.
	Time time.Time
	// Certificate is the signing certificate.
	Certificate *x509.Certificate
	// LogIndex is the transparency log entry's index.
	LogIndex int64
}

type jsonBundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		Certificate *struct {
			RawBytes string `json:"rawBytes"`
		} `json:"certificate"`
		TlogEntries               []jsonTlogEntry `json:"tlogEntries"`
		TimestampVerificationData struct {
			RFC3161Timestamps []struct {
				SignedTimestamp string `json:"signedTimestamp"`
			} `json:"rfc3161Timestamps"`
		} `json:"timestampVerificationData"`
	} `json:"verificationMaterial"`
	MessageSignature *struct {
		MessageDigest struct {
			Algorithm string `json:"algorithm"`
			Digest    string `json:"digest"`
		} `json:"messageDigest"`
		Signature string `json:"signature"`
	} `json:"messageSignature"`
	DSSEEnvelope *dsseEnvelope `json:"dsseEnvelope"`
}

type dsseEnvelope struct {
	Payload     string `json:"payload"`
	PayloadType string `json:"payloadType"`
	Signatures  []struct {
		Sig   string `json:"sig"`
		KeyID string `json:"keyid"`
	} `json:"signatures"`
}

type jsonTlogEntry struct {
	LogIndex jsonInt `json:"logIndex"`
	LogID    struct {
		KeyID string `json:"keyId"`
	} `json:"logId"`
	KindVersion struct {
		Kind    string `json:"kind"`
		Version string `json:"version"`
	} `json:"kindVersion"`
	IntegratedTime   jsonInt `json:"integratedTime"`
	InclusionPromise *struct {
		SignedEntryTimestamp string `json:"signedEntryTimestamp"`
	} `json:"inclusionPromise"`
	InclusionProof *struct {
		LogIndex   jsonInt  `json:"logIndex"`
		RootHash   string   `json:"rootHash"`
		TreeSize   jsonInt  `json:"treeSize"`
		Hashes     []string `json:"hashes"`
		Checkpoint struct {
			Envelope string `json:"envelope"`
		} `json:"checkpoint"`
	} `json:"inclusionProof"`
	CanonicalizedBody string `json:"canonicalizedBody"`
}

// jsonInt is an int64 as protobuf JSON writes it (a string), or a plain number.
type jsonInt int64

func (n *jsonInt) UnmarshalJSON(b []byte) error {
	s := string(b)
	if len(s) >= 2 && s[0] == '"' {
		s = s[1 : len(s)-1]
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("not an integer: %s", b)
	}
	*n = jsonInt(v)
	return nil
}

// signed is what a bundle's content says was signed: the signature bytes, what the tlog body must record and how
// to check the signature with the certificate's key.
type signed struct {
	signature []byte
	kind      string
	check     func(pub *ecdsa.PublicKey) bool
	body      func(body []byte, certPEM []byte) error
}

// VerifyBlob checks a Sigstore bundle whose content is a message signature over artifact.
func VerifyBlob(bundle, artifact []byte, root *TrustedRoot, id Identity, opts BundleOptions) (*Verified, error) {
	b, err := parseBundle(bundle)
	if err != nil {
		return nil, err
	}
	ms := b.MessageSignature
	if ms == nil || b.DSSEEnvelope != nil {
		return nil, errors.New("bundle: not a message signature")
	}
	if ms.MessageDigest.Algorithm != "SHA2_256" {
		return nil, fmt.Errorf("bundle: digest algorithm %q", ms.MessageDigest.Algorithm)
	}
	digest := sha256.Sum256(artifact)
	if got, err := base64.StdEncoding.DecodeString(ms.MessageDigest.Digest); err != nil || !bytes.Equal(got, digest[:]) {
		return nil, errors.New("bundle: the message digest is not the artefact's: it signs something else")
	}
	sig, err := base64.StdEncoding.DecodeString(ms.Signature)
	if err != nil || len(sig) == 0 {
		return nil, errors.New("bundle: malformed signature")
	}
	s := signed{
		signature: sig,
		kind:      "hashedrekord",
		check:     func(pub *ecdsa.PublicKey) bool { return ecdsa.VerifyASN1(pub, digest[:], sig) },
		body:      func(body, certPEM []byte) error { return checkHashedRekord(body, digest[:], sig, certPEM) },
	}
	return verifyBundle(b, s, root, id, opts)
}

// VerifyDSSE checks a Sigstore bundle whose content is a DSSE envelope with one signature, and returns the payload
// with its type.
func VerifyDSSE(bundle []byte, root *TrustedRoot, id Identity, opts BundleOptions) (payloadType string, payload []byte, v *Verified, err error) {
	b, err := parseBundle(bundle)
	if err != nil {
		return "", nil, nil, err
	}
	env := b.DSSEEnvelope
	if env == nil || b.MessageSignature != nil {
		return "", nil, nil, errors.New("bundle: not a DSSE envelope")
	}
	if len(env.Signatures) != 1 {
		return "", nil, nil, fmt.Errorf("bundle: DSSE envelope with %d signatures, want one", len(env.Signatures))
	}
	payload, err = base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return "", nil, nil, errors.New("bundle: malformed DSSE payload")
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil || len(sig) == 0 {
		return "", nil, nil, errors.New("bundle: malformed DSSE signature")
	}
	pae := PAE(env.PayloadType, payload)
	paeSum := sha256.Sum256(pae)
	s := signed{
		signature: sig,
		kind:      "dsse",
		check:     func(pub *ecdsa.PublicKey) bool { return ecdsa.VerifyASN1(pub, paeSum[:], sig) },
		body:      func(body, certPEM []byte) error { return checkDSSERekord(body, payload, sig, certPEM) },
	}
	v, err = verifyBundle(b, s, root, id, opts)
	if err != nil {
		return "", nil, nil, err
	}
	return env.PayloadType, payload, v, nil
}

// PAE is DSSE's pre-authentication encoding.
func PAE(payloadType string, payload []byte) []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload)
}

func parseBundle(data []byte) (*jsonBundle, error) {
	if len(data) > MaxBundleSize {
		return nil, errors.New("bundle: too large")
	}
	var b jsonBundle
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	if b.MediaType != BundleMediaType {
		return nil, fmt.Errorf("bundle: media type %q, want %q", b.MediaType, BundleMediaType)
	}
	if b.VerificationMaterial.Certificate == nil {
		return nil, errors.New("bundle: no signing certificate")
	}
	return &b, nil
}

func verifyBundle(b *jsonBundle, s signed, root *TrustedRoot, id Identity, opts BundleOptions) (*Verified, error) {
	if root == nil {
		return nil, errors.New("bundle: no trusted root")
	}
	if id.SAN == "" || id.Issuer == "" {
		return nil, errors.New("bundle: no expected identity")
	}
	der, err := base64.StdEncoding.DecodeString(b.VerificationMaterial.Certificate.RawBytes)
	if err != nil {
		return nil, errors.New("bundle: malformed certificate")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("bundle: certificate: %w", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("bundle: the signing key is not ECDSA P-256")
	}
	if !s.check(pub) {
		return nil, errors.New("bundle: the signature does not verify with the certificate's key")
	}
	if err := checkIdentity(cert, id); err != nil {
		return nil, err
	}

	// The transparency log: exactly one entry, of the content's kind, included in a checkpoint the log signed.
	entries := b.VerificationMaterial.TlogEntries
	if len(entries) != 1 {
		return nil, fmt.Errorf("bundle: %d transparency log entries, want one", len(entries))
	}
	certPEM := pemCert(der)
	integrated, err := verifyTlogEntry(&entries[0], s, certPEM, root)
	if err != nil {
		return nil, err
	}

	// The verified times: every RFC 3161 timestamp must verify; the integrated time counts only when proven.
	var times []time.Time
	for i, ts := range b.VerificationMaterial.TimestampVerificationData.RFC3161Timestamps {
		tok, err := base64.StdEncoding.DecodeString(ts.SignedTimestamp)
		if err != nil {
			return nil, fmt.Errorf("bundle: timestamp %d: malformed", i)
		}
		t, err := VerifyTimestamp(tok, s.signature, root)
		if err != nil {
			return nil, fmt.Errorf("bundle: timestamp %d: %w", i, err)
		}
		times = append(times, t)
	}
	switch {
	case len(times) > 0:
	case opts.RequireRFC3161:
		return nil, errors.New("bundle: no RFC 3161 timestamp; a bundle without a verified timestamp is refused")
	case !integrated.IsZero():
		times = append(times, integrated)
	default:
		return nil, errors.New("bundle: no verified timestamp (no RFC 3161 timestamp, no signed entry timestamp)")
	}
	signedAt := slices.MinFunc(times, func(a, b time.Time) int { return a.Compare(b) })
	if !integrated.IsZero() && !slices.Contains(times, integrated) {
		times = append(times, integrated)
	}
	// The certificate chains to a trusted CA, and it and the CA were valid at every verified time.
	for _, t := range times {
		if err := checkChain(cert, root, t); err != nil {
			return nil, err
		}
	}
	return &Verified{Time: signedAt, Certificate: cert, LogIndex: int64(entries[0].LogIndex)}, nil
}

func checkChain(cert *x509.Certificate, root *TrustedRoot, t time.Time) error {
	last := errors.New("no certificate authority in the trusted root was valid then")
	for _, ca := range root.CAs {
		if !ca.ValidFor.Contains(t) {
			continue
		}
		roots, inter := ca.pools()
		_, err := cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: t,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
		if err == nil {
			return nil
		}
		last = err
	}
	return fmt.Errorf("bundle: the signing certificate is not valid at %s: %w", t.UTC().Format(time.RFC3339), last)
}

func checkIdentity(cert *x509.Certificate, id Identity) error {
	if len(cert.URIs) != 1 || len(cert.DNSNames)+len(cert.EmailAddresses)+len(cert.IPAddresses) != 0 {
		return errors.New("bundle: the certificate does not name exactly one URI identity")
	}
	if san := cert.URIs[0].String(); san != id.SAN {
		return fmt.Errorf("bundle: signed by %s, not by %s", san, id.SAN)
	}
	issuer, err := certIssuer(cert)
	if err != nil {
		return err
	}
	if issuer != id.Issuer {
		return fmt.Errorf("bundle: OIDC issuer %q, want %q", issuer, id.Issuer)
	}
	for _, c := range []struct {
		oid        asn1.ObjectIdentifier
		want, name string
	}{{oidSourceRepoURI, id.SourceRepository, "source repository"}, {oidSourceRepoDigst, id.SourceCommit, "source commit"},
		{oidSourceRepoRef, id.SourceRef, "source ref"}} {
		if c.want == "" {
			continue
		}
		got, ok, err := utf8Extension(cert, c.oid)
		if err != nil {
			return err
		}
		if !ok || got != c.want {
			return fmt.Errorf("bundle: the certificate's %s is %q, want %q", c.name, got, c.want)
		}
	}
	return nil
}

func certIssuer(cert *x509.Certificate) (string, error) {
	if v, ok, err := utf8Extension(cert, oidIssuerV2); err != nil || ok {
		return v, err
	}
	for _, e := range cert.Extensions {
		if e.Id.Equal(oidIssuerV1) {
			return string(e.Value), nil
		}
	}
	return "", errors.New("bundle: the certificate names no OIDC issuer")
}

// utf8Extension reads an extension whose value is a DER UTF8String (Fulcio's extensions from 1.8 on).
func utf8Extension(cert *x509.Certificate, oid asn1.ObjectIdentifier) (string, bool, error) {
	for _, e := range cert.Extensions {
		if !e.Id.Equal(oid) {
			continue
		}
		var s string
		rest, err := asn1.UnmarshalWithParams(e.Value, &s, "utf8")
		if err != nil || len(rest) != 0 {
			return "", false, fmt.Errorf("bundle: certificate extension %s is malformed", oid)
		}
		return s, true, nil
	}
	return "", false, nil
}
