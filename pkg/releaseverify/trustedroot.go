package releaseverify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TrustedRootMediaType is the media type of a Sigstore trusted root (the protobuf-specs TrustedRoot, as JSON).
const TrustedRootMediaType = "application/vnd.dev.sigstore.trustedroot+json;version=0.1"

// MaxTrustedRootSize bounds a trusted root file; the public one is a few tens of kilobytes.
const MaxTrustedRootSize = 1 << 20

// TrustedRoot is what a Sigstore bundle is checked against: the certificate authorities that issue signing
// certificates (Fulcio), the transparency logs (Rekor) and the timestamp authorities.
type TrustedRoot struct {
	CAs  []Authority
	TSAs []Authority
	Logs []TransparencyLog
}

// Authority is a certificate authority or a timestamp authority: its chain, leaf first (for a CA the first is its
// issuing certificate, the last the root; for a TSA the first is the signing certificate), and the window in which
// it may be relied on.
type Authority struct {
	Chain    []*x509.Certificate
	ValidFor Window
}

// TransparencyLog is a Rekor log: its key, the log id (SHA-256 of the key's PKIX encoding) and its window.
type TransparencyLog struct {
	ID       [32]byte
	Key      crypto.PublicKey
	ValidFor Window
}

// Window is a validity period; a zero End is open.
type Window struct {
	Start, End time.Time
}

// Contains reports whether t is in the window.
func (w Window) Contains(t time.Time) bool {
	return !t.Before(w.Start) && (w.End.IsZero() || !t.After(w.End))
}

type jsonTrustedRoot struct {
	MediaType string `json:"mediaType"`
	Tlogs     []struct {
		HashAlgorithm string `json:"hashAlgorithm"`
		PublicKey     struct {
			RawBytes   string     `json:"rawBytes"`
			KeyDetails string     `json:"keyDetails"`
			ValidFor   jsonWindow `json:"validFor"`
		} `json:"publicKey"`
		LogID struct {
			KeyID string `json:"keyId"`
		} `json:"logId"`
	} `json:"tlogs"`
	CertificateAuthorities []jsonAuthority `json:"certificateAuthorities"`
	TimestampAuthorities   []jsonAuthority `json:"timestampAuthorities"`
}

type jsonAuthority struct {
	CertChain struct {
		Certificates []struct {
			RawBytes string `json:"rawBytes"`
		} `json:"certificates"`
	} `json:"certChain"`
	ValidFor jsonWindow `json:"validFor"`
}

type jsonWindow struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

func (w jsonWindow) parse() (Window, error) {
	var out Window
	var err error
	if w.Start == "" {
		return out, errors.New("a validity window without a start")
	}
	if out.Start, err = time.Parse(time.RFC3339Nano, w.Start); err != nil {
		return out, fmt.Errorf("validity start: %w", err)
	}
	if w.End != "" {
		if out.End, err = time.Parse(time.RFC3339Nano, w.End); err != nil {
			return out, fmt.Errorf("validity end: %w", err)
		}
	}
	return out, nil
}

// ParseTrustedRoot reads a Sigstore trusted root (trusted_root.json). Certificate transparency logs, which this
// verifier doesn't use, are ignored.
func ParseTrustedRoot(data []byte) (*TrustedRoot, error) {
	if len(data) > MaxTrustedRootSize {
		return nil, errors.New("trusted root: too large")
	}
	var j jsonTrustedRoot
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, fmt.Errorf("trusted root: %w", err)
	}
	if j.MediaType != TrustedRootMediaType {
		return nil, fmt.Errorf("trusted root: media type %q, want %q", j.MediaType, TrustedRootMediaType)
	}
	r := &TrustedRoot{}
	for i, t := range j.Tlogs {
		if t.HashAlgorithm != "SHA2_256" {
			return nil, fmt.Errorf("trusted root: tlog %d: hash algorithm %q", i, t.HashAlgorithm)
		}
		der, err := base64.StdEncoding.DecodeString(t.PublicKey.RawBytes)
		if err != nil {
			return nil, fmt.Errorf("trusted root: tlog %d key: %w", i, err)
		}
		key, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, fmt.Errorf("trusted root: tlog %d key: %w", i, err)
		}
		switch key.(type) {
		case *ecdsa.PublicKey, ed25519.PublicKey:
		default:
			return nil, fmt.Errorf("trusted root: tlog %d: unsupported key type %T", i, key)
		}
		id, err := base64.StdEncoding.DecodeString(t.LogID.KeyID)
		if err != nil {
			return nil, fmt.Errorf("trusted root: tlog %d id: %w", i, err)
		}
		sum := sha256.Sum256(der)
		if string(id) != string(sum[:]) {
			return nil, fmt.Errorf("trusted root: tlog %d: the log id is not the SHA-256 of its key", i)
		}
		w, err := t.PublicKey.ValidFor.parse()
		if err != nil {
			return nil, fmt.Errorf("trusted root: tlog %d: %w", i, err)
		}
		r.Logs = append(r.Logs, TransparencyLog{ID: sum, Key: key, ValidFor: w})
	}
	var err error
	if r.CAs, err = parseAuthorities("certificate authority", j.CertificateAuthorities); err != nil {
		return nil, err
	}
	if r.TSAs, err = parseAuthorities("timestamp authority", j.TimestampAuthorities); err != nil {
		return nil, err
	}
	if len(r.CAs) == 0 || len(r.Logs) == 0 || len(r.TSAs) == 0 {
		return nil, errors.New("trusted root: needs at least one certificate authority, transparency log and timestamp authority")
	}
	return r, nil
}

func parseAuthorities(what string, in []jsonAuthority) ([]Authority, error) {
	var out []Authority
	for i, a := range in {
		if len(a.CertChain.Certificates) == 0 {
			return nil, fmt.Errorf("trusted root: %s %d: no certificates", what, i)
		}
		var chain []*x509.Certificate
		for _, c := range a.CertChain.Certificates {
			der, err := base64.StdEncoding.DecodeString(c.RawBytes)
			if err != nil {
				return nil, fmt.Errorf("trusted root: %s %d: %w", what, i, err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("trusted root: %s %d: %w", what, i, err)
			}
			chain = append(chain, cert)
		}
		w, err := a.ValidFor.parse()
		if err != nil {
			return nil, fmt.Errorf("trusted root: %s %d: %w", what, i, err)
		}
		out = append(out, Authority{Chain: chain, ValidFor: w})
	}
	return out, nil
}

func (r *TrustedRoot) log(id []byte) (*TransparencyLog, bool) {
	for i := range r.Logs {
		if string(r.Logs[i].ID[:]) == string(id) {
			return &r.Logs[i], true
		}
	}
	return nil, false
}

// pools returns the roots and the intermediates of an authority's chain.
func (a Authority) pools() (roots, intermediates *x509.CertPool) {
	roots, intermediates = x509.NewCertPool(), x509.NewCertPool()
	last := len(a.Chain) - 1
	roots.AddCert(a.Chain[last])
	for _, c := range a.Chain[:last] {
		intermediates.AddCert(c)
	}
	return roots, intermediates
}

// String names an authority by its first certificate's subject.
func (a Authority) String() string {
	if len(a.Chain) == 0 {
		return "(empty)"
	}
	return strings.TrimSpace(a.Chain[0].Subject.String())
}
