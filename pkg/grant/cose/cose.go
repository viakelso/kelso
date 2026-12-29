// Package cose implements the one COSE profile kelso signs with: COSE_Sign1 (RFC 9052, tag 18) over a
// deterministic-CBOR payload, signed with pure Ed25519 (06 Grant format).
//
// Profile:
//
//	COSE_Sign1 = #6.18([ protected: bstr .cbor {1: alg, 3: content type, 4: kid}, unprotected: {}, payload: bstr,
//	                     signature: bstr .size 64 ])
//	Sig_structure = ["Signature1", protected, h'', payload]
//
// Signers emit alg Ed25519 (-19, RFC 9864); verifiers also accept the deprecated EdDSA (-8). The content type
// separates grants, keysets and receipts, so a signature made for one can never be read as another. The protected
// header carries exactly these three parameters and the unprotected header is empty; anything else is rejected.
package cose

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"viakelso.com/kelso/pkg/grant/dcbor"
)

// COSE algorithm identifiers.
const (
	AlgEd25519 = -19 // RFC 9864, fully specified Ed25519; emitted
	AlgEdDSA   = -8  // deprecated polymorphic EdDSA; accepted
)

// Sign1Tag is the CBOR tag of a tagged COSE_Sign1 message.
const Sign1Tag = 18

// MaxMessage bounds the size of a COSE_Sign1 message accepted by Parse.
const MaxMessage = 256 << 10

// Errors. They never quote the message.
var (
	ErrMalformed   = errors.New("cose: malformed COSE_Sign1")
	ErrAlgorithm   = errors.New("cose: unsupported algorithm")
	ErrContentType = errors.New("cose: unexpected content type")
	ErrSignature   = errors.New("cose: signature invalid")
)

// Signer signs a message with pure Ed25519 under a key named KeyID. It takes the message, not a digest.
type Signer interface {
	KeyID() string
	Sign(ctx context.Context, message []byte) ([]byte, error)
}

// Header is the protected header of a kelso COSE_Sign1.
type Header struct {
	Alg         int
	ContentType string
	Kid         string
}

type protectedHeader struct {
	Alg         int    `cbor:"1,keyasint"`
	ContentType string `cbor:"3,keyasint"`
	Kid         []byte `cbor:"4,keyasint"`
}

type sign1 struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected map[int]cbor.RawMessage
	Payload     []byte
	Signature   []byte
}

// Message is a parsed, not yet verified COSE_Sign1.
type Message struct {
	Header    Header
	protected []byte
	Payload   []byte
	signature []byte
}

// Sign returns the tagged COSE_Sign1 of payload signed by s with alg -19.
func Sign(ctx context.Context, s Signer, contentType string, payload []byte) ([]byte, error) {
	kid := s.KeyID()
	if kid == "" || contentType == "" {
		return nil, errors.New("cose: empty kid or content type")
	}
	prot, err := dcbor.Marshal(protectedHeader{Alg: AlgEd25519, ContentType: contentType, Kid: []byte(kid)})
	if err != nil {
		return nil, err
	}
	tbs, err := sigStructure(prot, payload)
	if err != nil {
		return nil, err
	}
	sig, err := s.Sign(ctx, tbs)
	if err != nil {
		return nil, fmt.Errorf("cose: sign: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, errors.New("cose: signer returned a signature of the wrong size")
	}
	return encode(prot, payload, sig)
}

func encode(prot, payload, sig []byte) ([]byte, error) {
	body, err := dcbor.Marshal(sign1{Protected: prot, Unprotected: map[int]cbor.RawMessage{}, Payload: payload, Signature: sig})
	if err != nil {
		return nil, err
	}
	return dcbor.Tag(Sign1Tag, body), nil
}

var parseMode = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		MaxNestedLevels:  4,
		MaxArrayElements: 16,
		MaxMapPairs:      16,
		UTF8:             cbor.UTF8RejectInvalid,
	}.DecMode()
	if err != nil {
		panic(err) //nolint:forbidigo // static options; fails only on a programming error at init
	}
	return m
}()

// Parse checks the structure of a tagged COSE_Sign1 and the protected header against the profile, and that the
// content type equals want. It does not verify the signature.
func Parse(b []byte, wantContentType string) (*Message, error) {
	if len(b) > MaxMessage {
		return nil, ErrMalformed
	}
	var raw cbor.RawTag
	rest, err := parseMode.UnmarshalFirst(b, &raw)
	if err != nil || len(rest) != 0 || raw.Number != Sign1Tag {
		return nil, ErrMalformed
	}
	var m sign1
	if rest, err = parseMode.UnmarshalFirst(raw.Content, &m); err != nil || len(rest) != 0 {
		return nil, ErrMalformed
	}
	if len(m.Unprotected) != 0 || len(m.Signature) != ed25519.SignatureSize || m.Payload == nil {
		return nil, ErrMalformed
	}
	// The whole message must be canonical, so the bytes a receipt or audit entry hashes are unique.
	if again, err := encode(m.Protected, m.Payload, m.Signature); err != nil || !bytes.Equal(again, b) {
		return nil, ErrMalformed
	}
	var h protectedHeader
	if err := dcbor.Unmarshal(m.Protected, &h); err != nil {
		return nil, ErrMalformed
	}
	if h.Alg != AlgEd25519 && h.Alg != AlgEdDSA {
		return nil, ErrAlgorithm
	}
	if len(h.Kid) == 0 || h.ContentType == "" {
		return nil, ErrMalformed
	}
	if h.ContentType != wantContentType {
		return nil, ErrContentType
	}
	return &Message{
		Header:    Header{Alg: h.Alg, ContentType: h.ContentType, Kid: string(h.Kid)},
		protected: m.Protected,
		Payload:   m.Payload,
		signature: m.Signature,
	}, nil
}

// Verify checks the signature with an Ed25519 public key.
func (m *Message) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrSignature
	}
	tbs, err := sigStructure(m.protected, m.Payload)
	if err != nil {
		return ErrMalformed
	}
	if !ed25519.Verify(pub, tbs, m.signature) {
		return ErrSignature
	}
	return nil
}

func sigStructure(protected, payload []byte) ([]byte, error) {
	return dcbor.Marshal([]any{"Signature1", protected, []byte{}, payload})
}

// Ed25519Signer signs with an in-memory Ed25519 private key. For tests and for keys that live in a process (the
// broker identity key when no keychain backend is configured); gateways sign through KeyWrapper.
type Ed25519Signer struct {
	Kid  string
	Priv ed25519.PrivateKey
}

// KeyID returns the key id.
func (s Ed25519Signer) KeyID() string { return s.Kid }

// Sign signs message with pure Ed25519.
func (s Ed25519Signer) Sign(_ context.Context, message []byte) ([]byte, error) {
	if len(s.Priv) != ed25519.PrivateKeySize {
		return nil, errors.New("cose: invalid Ed25519 private key")
	}
	return ed25519.Sign(s.Priv, message), nil
}
