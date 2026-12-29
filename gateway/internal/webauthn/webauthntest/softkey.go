// Package webauthntest is a virtual authenticator for tests: a software passkey (ES256 or Ed25519, "none"
// attestation, user present and verified) that answers the gateway's creation and request options without a
// browser. Knobs make it misbehave in the ways the relying party must refuse: a foreign origin, a foreign RP ID,
// missing user verification, a cross-origin call, a replayed counter.
//
// It holds test key material only and is never a real authenticator.
package webauthntest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

// Alg selects the key type of a soft passkey.
type Alg int

// Algorithms.
const (
	ES256   Alg = -7
	Ed25519 Alg = -8
)

// Key is a software passkey.
type Key struct {
	Origin       string // the origin the "browser" reports
	RPID         string // the RP ID it hashes into authenticatorData
	CredentialID []byte
	UserHandle   []byte // set by Register from options.user.id
	Counter      uint32
	// BackupEligible and BackupState set the BE and BS flags (a synced passkey has both).
	BackupEligible, BackupState bool
	alg                         Alg
	ec                          *ecdsa.PrivateKey
	ed                          ed25519.PrivateKey
}

// New returns a fresh key for origin and rpID.
func New(origin, rpID string, alg Alg) *Key {
	k := &Key{Origin: origin, RPID: rpID, CredentialID: random(16), alg: alg}
	switch alg {
	case Ed25519:
		_, k.ed, _ = ed25519.GenerateKey(rand.Reader)
	default:
		k.alg = ES256
		k.ec, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return k
}

// Options change one ceremony.
type Options struct {
	Origin      string // override the reported origin
	RPID        string // override the RP ID hashed into authenticatorData
	Type        string // override clientDataJSON.type
	Challenge   []byte // override the challenge
	NoUV        bool   // clear the user-verified flag
	NoUP        bool   // clear the user-present flag
	CrossOrigin bool   // set crossOrigin: true
	Counter     *uint32
	KeepCounter bool   // don't increase the counter (replay)
	BE, BS      *bool  // override the key's backup eligibility and state flags
	Format      string // override the attestation format ("none")
}

func (k *Key) coseKey() []byte {
	var m map[int]any
	if k.alg == Ed25519 {
		m = map[int]any{1: 1, 3: int(Ed25519), -1: 6, -2: []byte(k.ed.Public().(ed25519.PublicKey))}
	} else {
		pub, _ := k.ec.PublicKey.Bytes() // 0x04 || X || Y
		m = map[int]any{1: 2, 3: int(ES256), -1: 1, -2: pub[1:33], -3: pub[33:65]}
	}
	b, _ := webauthncbor.Marshal(m)
	return b
}

// COSEKey is the credential public key as COSE_Key.
func (k *Key) COSEKey() []byte { return k.coseKey() }

func (k *Key) authData(o Options, attested bool) []byte {
	rp := k.RPID
	if o.RPID != "" {
		rp = o.RPID
	}
	h := sha256.Sum256([]byte(rp))
	flags := byte(0x01 | 0x04) // UP | UV
	if o.NoUP {
		flags &^= 0x01
	}
	if o.NoUV {
		flags &^= 0x04
	}
	if attested {
		flags |= 0x40
	}
	if pick(o.BE, k.BackupEligible) {
		flags |= 0x08
	}
	if pick(o.BS, k.BackupState) {
		flags |= 0x10
	}
	switch {
	case o.Counter != nil:
		k.Counter = *o.Counter
	case !o.KeepCounter:
		k.Counter++
	}
	out := slices.Concat(h[:], []byte{flags}, binary.BigEndian.AppendUint32(nil, k.Counter))
	if attested {
		out = slices.Concat(out, make([]byte, 16), binary.BigEndian.AppendUint16(nil, uint16(len(k.CredentialID))), /* #nosec G115 -- test ids are short */
			k.CredentialID, k.coseKey())
	}
	return out
}

func (k *Key) clientData(typ string, challenge string, o Options) []byte {
	origin := k.Origin
	if o.Origin != "" {
		origin = o.Origin
	}
	if o.Type != "" {
		typ = o.Type
	}
	if o.Challenge != nil {
		challenge = b64(o.Challenge)
	}
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": o.CrossOrigin})
	return b
}

func (k *Key) sign(msg []byte) []byte {
	if k.alg == Ed25519 {
		return ed25519.Sign(k.ed, msg)
	}
	d := sha256.Sum256(msg)
	sig, _ := ecdsa.SignASN1(rand.Reader, k.ec, d[:])
	return sig
}

type optionsJSON struct {
	Challenge string `json:"challenge"`
	RPID      string `json:"rpId"`
	RP        struct {
		ID string `json:"id"`
	} `json:"rp"`
	User struct {
		ID string `json:"id"`
	} `json:"user"`
}

func parseOptions(options []byte) (optionsJSON, error) {
	var o optionsJSON
	if err := json.Unmarshal(options, &o); err != nil || o.Challenge == "" {
		return o, errors.New("webauthntest: options without a challenge")
	}
	return o, nil
}

// Register answers PublicKeyCredentialCreationOptionsJSON with a RegistrationResponseJSON.
func (k *Key) Register(options []byte, o ...Options) ([]byte, error) {
	opt := first(o)
	opts, err := parseOptions(options)
	if err != nil {
		return nil, err
	}
	if k.UserHandle, err = base64.RawURLEncoding.DecodeString(opts.User.ID); err != nil {
		return nil, fmt.Errorf("webauthntest: user.id: %w", err)
	}
	cd := k.clientData("webauthn.create", opts.Challenge, opt)
	format := "none"
	if opt.Format != "" {
		format = opt.Format
	}
	att, err := webauthncbor.Marshal(map[string]any{"fmt": format, "attStmt": map[string]any{}, "authData": k.authData(opt, true)})
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"id": b64(k.CredentialID), "rawId": b64(k.CredentialID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64(cd), "attestationObject": b64(att), "transports": []string{"internal"},
		},
		"clientExtensionResults": map[string]any{},
	})
}

// Assertion is the raw parts of an assertion.
type Assertion struct {
	CredentialID, AuthenticatorData, ClientDataJSON, Signature, UserHandle []byte
}

// AssertRaw answers PublicKeyCredentialRequestOptionsJSON with the raw assertion parts.
func (k *Key) AssertRaw(options []byte, o ...Options) (Assertion, error) {
	opt := first(o)
	opts, err := parseOptions(options)
	if err != nil {
		return Assertion{}, err
	}
	cd := k.clientData("webauthn.get", opts.Challenge, opt)
	ad := k.authData(opt, false)
	h := sha256.Sum256(cd)
	return Assertion{
		CredentialID: k.CredentialID, AuthenticatorData: ad, ClientDataJSON: cd,
		Signature: k.sign(slices.Concat(ad, h[:])), UserHandle: k.UserHandle,
	}, nil
}

// Assert answers PublicKeyCredentialRequestOptionsJSON with an AuthenticationResponseJSON.
func (k *Key) Assert(options []byte, o ...Options) ([]byte, error) {
	a, err := k.AssertRaw(options, o...)
	if err != nil {
		return nil, err
	}
	return AssertionJSON(a), nil
}

// AssertionJSON encodes raw assertion parts as an AuthenticationResponseJSON.
func AssertionJSON(a Assertion) []byte {
	resp := map[string]any{
		"clientDataJSON": b64(a.ClientDataJSON), "authenticatorData": b64(a.AuthenticatorData), "signature": b64(a.Signature),
	}
	if len(a.UserHandle) > 0 {
		resp["userHandle"] = b64(a.UserHandle)
	}
	b, _ := json.Marshal(map[string]any{
		"id": b64(a.CredentialID), "rawId": b64(a.CredentialID), "type": "public-key", "response": resp,
		"clientExtensionResults": map[string]any{},
	})
	return b
}

func pick(o *bool, d bool) bool {
	if o != nil {
		return *o
	}
	return d
}

func first(o []Options) Options {
	if len(o) > 0 {
		return o[0]
	}
	return Options{}
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
