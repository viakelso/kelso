package sigstore

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"
)

var (
	oidSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA256            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidECDSAWithSHA256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidTSAPolicy         = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2}
)

type messageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

type tstInfo struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint messageImprint
	SerialNumber   *big.Int
	GenTime        asn1.RawValue
}

type encapContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     []byte `asn1:"explicit,tag:0"`
}

type issuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type signerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
}

type signedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo encapContentInfo
	Certificates     asn1.RawValue
	SignerInfos      []signerInfo `asn1:"set"`
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue
}

// Timestamp is an RFC 3161 timestamp token over signature (its SHA-256), at the stand-in's Now, signed by its
// timestamp authority, with the authority's certificate inside as a real one carries it.
func (s *StandIn) Timestamp(signature []byte) ([]byte, error) {
	imprint := sha256.Sum256(signature)
	sha := pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}
	s.mu.Lock()
	s.serialNo++
	serial := big.NewInt(s.serialNo)
	s.mu.Unlock()
	info, err := asn1.Marshal(tstInfo{Version: 1, Policy: oidTSAPolicy,
		MessageImprint: messageImprint{HashAlgorithm: sha, HashedMessage: imprint[:]}, SerialNumber: serial,
		GenTime: asn1.RawValue{Tag: asn1.TagGeneralizedTime, Bytes: []byte(s.Now().UTC().Format("20060102150405.000Z"))}})
	if err != nil {
		return nil, err
	}
	attr := func(oid asn1.ObjectIdentifier, v any) ([]byte, error) {
		inner, err := asn1.Marshal(v)
		if err != nil {
			return nil, err
		}
		return asn1.Marshal(attribute{Type: oid, Values: asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: inner}})
	}
	ct, err := attr(oidAttrContentType, oidTSTInfo)
	if err != nil {
		return nil, err
	}
	infoSum := sha256.Sum256(info)
	md, err := attr(oidAttrMessageDigest, infoSum[:])
	if err != nil {
		return nil, err
	}
	attrs := append(ct, md...) // DER SET OF orders by encoding; content type (…9.3) sorts before the digest (…9.4)
	toSign, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: attrs})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(toSign)
	sig, err := ecdsa.SignASN1(rand.Reader, s.tsaKey, sum[:])
	if err != nil {
		return nil, err
	}
	sid, err := asn1.Marshal(issuerAndSerial{Issuer: asn1.RawValue{FullBytes: s.tsaLeaf.RawIssuer}, Serial: s.tsaLeaf.SerialNumber})
	if err != nil {
		return nil, err
	}
	sd, err := asn1.Marshal(signedData{Version: 3, DigestAlgorithms: []pkix.AlgorithmIdentifier{sha},
		EncapContentInfo: encapContentInfo{EContentType: oidTSTInfo, EContent: info},
		Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: s.tsaLeaf.Raw},
		SignerInfos: []signerInfo{{Version: 1, SID: asn1.RawValue{FullBytes: sid}, DigestAlgorithm: sha,
			SignedAttrs:        asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: attrs},
			SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidECDSAWithSHA256}, Signature: sig}}})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(contentInfo{ContentType: oidSignedData,
		Content: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sd}})
}

// At returns a clock fixed at t, for Now.
func At(t time.Time) func() time.Time { return func() time.Time { return t } }
