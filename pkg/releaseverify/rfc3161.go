package releaseverify

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// RFC 3161 and CMS object identifiers.
var (
	oidSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA256            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidECDSAWithSHA256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSAWithSHA512   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidRSAEncryption     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidSHA256WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
)

// MaxTimestampSize bounds a timestamp token.
const MaxTimestampSize = 64 << 10

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type signedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo struct {
		EContentType asn1.ObjectIdentifier
		EContent     []byte `asn1:"explicit,tag:0"`
	}
	Certificates asn1.RawValue `asn1:"optional,tag:0"`
	CRLs         asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos  []signerInfo  `asn1:"set"`
}

type signerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type messageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

type accuracy struct {
	Seconds int `asn1:"optional"`
	Millis  int `asn1:"optional,tag:0"`
	Micros  int `asn1:"optional,tag:1"`
}

type tstInfo struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint messageImprint
	SerialNumber   *big.Int
	GenTime        asn1.RawValue
	Accuracy       accuracy      `asn1:"optional"`
	Ordering       bool          `asn1:"optional,default:false"`
	Nonce          *big.Int      `asn1:"optional"`
	TSA            asn1.RawValue `asn1:"optional,explicit,tag:0"`
	Extensions     asn1.RawValue `asn1:"optional,tag:1"`
}

func hashFor(oid asn1.ObjectIdentifier) (crypto.Hash, bool) {
	switch {
	case oid.Equal(oidSHA256):
		return crypto.SHA256, true
	case oid.Equal(oidSHA384):
		return crypto.SHA384, true
	case oid.Equal(oidSHA512):
		return crypto.SHA512, true
	}
	return 0, false
}

// signatureAlgorithm maps a signer info's digest and signature algorithms to x509's.
func signatureAlgorithm(digest crypto.Hash, sig asn1.ObjectIdentifier) (x509.SignatureAlgorithm, bool) {
	switch {
	case sig.Equal(oidECDSAWithSHA256) && digest == crypto.SHA256:
		return x509.ECDSAWithSHA256, true
	case sig.Equal(oidECDSAWithSHA384) && digest == crypto.SHA384:
		return x509.ECDSAWithSHA384, true
	case sig.Equal(oidECDSAWithSHA512) && digest == crypto.SHA512:
		return x509.ECDSAWithSHA512, true
	case (sig.Equal(oidSHA256WithRSA) || sig.Equal(oidRSAEncryption)) && digest == crypto.SHA256:
		return x509.SHA256WithRSA, true
	case (sig.Equal(oidSHA384WithRSA) || sig.Equal(oidRSAEncryption)) && digest == crypto.SHA384:
		return x509.SHA384WithRSA, true
	case (sig.Equal(oidSHA512WithRSA) || sig.Equal(oidRSAEncryption)) && digest == crypto.SHA512:
		return x509.SHA512WithRSA, true
	}
	return 0, false
}

// VerifyTimestamp checks an RFC 3161 timestamp token over signature (Sigstore timestamps the signature bytes): the
// token is signed by a timestamp authority of the trusted root whose window and certificate chain cover the time it
// states, and its message imprint is the signature's hash. It returns that time.
func VerifyTimestamp(token, signature []byte, root *TrustedRoot) (time.Time, error) {
	if len(token) > MaxTimestampSize {
		return time.Time{}, errors.New("timestamp: too large")
	}
	var ci contentInfo
	if rest, err := asn1.Unmarshal(token, &ci); err != nil || len(rest) != 0 || !ci.ContentType.Equal(oidSignedData) {
		return time.Time{}, errors.New("timestamp: not a CMS signed-data token")
	}
	var sd signedData
	if rest, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil || len(rest) != 0 {
		return time.Time{}, errors.New("timestamp: malformed signed data")
	}
	if !sd.EncapContentInfo.EContentType.Equal(oidTSTInfo) {
		return time.Time{}, errors.New("timestamp: the token holds no TSTInfo")
	}
	if len(sd.SignerInfos) != 1 {
		return time.Time{}, errors.New("timestamp: want exactly one signer")
	}
	var info tstInfo
	if rest, err := asn1.Unmarshal(sd.EncapContentInfo.EContent, &info); err != nil || len(rest) != 0 || info.Version != 1 {
		return time.Time{}, errors.New("timestamp: malformed TSTInfo")
	}
	genTime, err := parseGeneralizedTime(info.GenTime)
	if err != nil {
		return time.Time{}, err
	}
	h, ok := hashFor(info.MessageImprint.HashAlgorithm.Algorithm)
	if !ok {
		return time.Time{}, errors.New("timestamp: unsupported message imprint hash")
	}
	hh := h.New()
	hh.Write(signature)
	if !bytes.Equal(hh.Sum(nil), info.MessageImprint.HashedMessage) {
		return time.Time{}, errors.New("timestamp: it is not over this signature")
	}

	si := sd.SignerInfos[0]
	signedAttrs, err := checkSignedAttrs(si, sd.EncapContentInfo.EContent)
	if err != nil {
		return time.Time{}, err
	}
	dh, _ := hashFor(si.DigestAlgorithm.Algorithm)
	alg, ok := signatureAlgorithm(dh, si.SignatureAlgorithm.Algorithm)
	if !ok {
		return time.Time{}, errors.New("timestamp: unsupported signature algorithm")
	}
	// The signer is a trusted timestamp authority's signing certificate: certificates the token carries aren't
	// trusted on their own.
	for _, tsa := range root.TSAs {
		if !tsa.ValidFor.Contains(genTime) || tsa.Chain[0].CheckSignature(alg, signedAttrs, si.Signature) != nil {
			continue
		}
		roots, inter := tsa.pools()
		if _, err := tsa.Chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: genTime,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}}); err != nil {
			return time.Time{}, fmt.Errorf("timestamp: the authority's certificate is not valid then: %w", err)
		}
		return genTime, nil
	}
	return time.Time{}, errors.New("timestamp: not signed by a timestamp authority of the trusted root")
}

// checkSignedAttrs checks the content type and message digest attributes and returns the DER the signature covers
// (the attributes as a SET, not with their [0] tag).
func checkSignedAttrs(si signerInfo, content []byte) ([]byte, error) {
	if len(si.SignedAttrs.FullBytes) == 0 {
		return nil, errors.New("timestamp: no signed attributes")
	}
	h, ok := hashFor(si.DigestAlgorithm.Algorithm)
	if !ok {
		return nil, errors.New("timestamp: unsupported digest algorithm")
	}
	var contentType, digest bool
	rest := si.SignedAttrs.Bytes
	for len(rest) > 0 {
		var a attribute
		var err error
		if rest, err = asn1.Unmarshal(rest, &a); err != nil {
			return nil, errors.New("timestamp: malformed signed attribute")
		}
		switch {
		case a.Type.Equal(oidAttrContentType):
			var oid asn1.ObjectIdentifier
			if r, err := asn1.Unmarshal(a.Values.Bytes, &oid); err != nil || len(r) != 0 || !oid.Equal(oidTSTInfo) || contentType {
				return nil, errors.New("timestamp: bad content type attribute")
			}
			contentType = true
		case a.Type.Equal(oidAttrMessageDigest):
			var d []byte
			hh := h.New()
			hh.Write(content)
			if r, err := asn1.Unmarshal(a.Values.Bytes, &d); err != nil || len(r) != 0 || !bytes.Equal(d, hh.Sum(nil)) || digest {
				return nil, errors.New("timestamp: the message digest attribute does not match the TSTInfo")
			}
			digest = true
		}
	}
	if !contentType || !digest {
		return nil, errors.New("timestamp: missing content type or message digest attribute")
	}
	der := bytes.Clone(si.SignedAttrs.FullBytes)
	der[0] = 0x31 // the [0] IMPLICIT tag becomes SET OF
	return der, nil
}

// parseGeneralizedTime reads a DER GeneralizedTime, with fractional seconds (which encoding/asn1 doesn't take).
func parseGeneralizedTime(v asn1.RawValue) (time.Time, error) {
	if v.Class != asn1.ClassUniversal || v.Tag != asn1.TagGeneralizedTime {
		return time.Time{}, errors.New("timestamp: malformed time")
	}
	s := string(v.Bytes)
	if !strings.HasSuffix(s, "Z") || len(s) < 15 {
		return time.Time{}, errors.New("timestamp: the time is not in UTC")
	}
	layout := "20060102150405Z"
	if len(s) > 15 {
		if s[14] != '.' {
			return time.Time{}, errors.New("timestamp: malformed time")
		}
		layout = "20060102150405." + strings.Repeat("0", len(s)-16) + "Z"
	}
	t, err := time.Parse(layout, s)
	if err != nil {
		return time.Time{}, errors.New("timestamp: malformed time")
	}
	return t.UTC(), nil
}
