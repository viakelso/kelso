package stack

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/fxamacker/cbor/v2"
)

// Passkey is a virtual platform authenticator: one ES256 credential with "none" attestation that is always user
// present and verified, answering the gateway's WebAuthn options as a browser would for origin and rpID. It holds
// test key material only. It is safe for concurrent use.
//
// Every assertion carries the next sign counter, and the gateway refuses one whose counter isn't above the last it
// accepted (a possible clone). So an assertion must reach the gateway before the passkey makes the next one:
// callers make it and send it inside Ceremony, which runs one ceremony of the passkey at a time.
type Passkey struct {
	origin, rpID string
	id           []byte
	key          *ecdsa.PrivateKey

	ceremony sync.Mutex // held from an assertion (or registration) until the request carrying it is answered
	mu       sync.Mutex
	user     []byte
	counter  uint32
}

// NewPasskey makes a passkey for origin and rpID.
func NewPasskey(origin, rpID string) (*Passkey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	return &Passkey{origin: origin, rpID: rpID, id: id, key: key}, nil
}

// Ceremony runs fn, which makes one assertion or registration of the passkey and sends it, while no other
// ceremony of the passkey runs. fn must not start another ceremony (a sign-in to renew a session included).
func (p *Passkey) Ceremony(fn func() error) error {
	p.ceremony.Lock()
	defer p.ceremony.Unlock()
	return fn()
}

// B64u is unpadded base64url.
func B64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// webauthnOptions is the part of PublicKeyCredentialCreationOptionsJSON / RequestOptionsJSON the authenticator reads.
type webauthnOptions struct {
	Challenge string `json:"challenge"`
	RPID      string `json:"rpId"`
	RP        struct {
		ID string `json:"id"`
	} `json:"rp"`
	User struct {
		ID string `json:"id"`
	} `json:"user"`
	AllowCredentials []struct {
		ID string `json:"id"`
	} `json:"allowCredentials"`
}

func parseWebAuthnOptions(raw []byte) (webauthnOptions, error) {
	var o webauthnOptions
	if err := json.Unmarshal(raw, &o); err != nil {
		return o, err
	}
	if o.Challenge == "" {
		return o, errors.New("passkey: options without a challenge")
	}
	return o, nil
}

func (p *Passkey) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": p.origin, "crossOrigin": false})
	return b
}

// authData builds authenticator data; the caller holds mu.
func (p *Passkey) authData(attested bool) ([]byte, error) {
	h := sha256.Sum256([]byte(p.rpID))
	flags := byte(0x01 | 0x04) // user present, user verified
	if attested {
		flags |= 0x40
	}
	p.counter++
	out := slices.Concat(h[:], []byte{flags}, binary.BigEndian.AppendUint32(nil, p.counter))
	if !attested {
		return out, nil
	}
	pub, err := p.key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		return nil, err
	}
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:65]})
	if err != nil {
		return nil, err
	}
	if len(p.id) > 0xffff {
		return nil, errors.New("passkey: credential id too long")
	}
	return slices.Concat(out, make([]byte, 16), binary.BigEndian.AppendUint16(nil, uint16(len(p.id))), p.id, cose), nil //nolint:gosec // G115: bounded above
}

// Register answers creation options with a RegistrationResponseJSON.
func (p *Passkey) Register(options []byte) (map[string]any, error) {
	o, err := parseWebAuthnOptions(options)
	if err != nil {
		return nil, err
	}
	if rp := o.RP.ID; rp != "" && rp != p.rpID {
		return nil, fmt.Errorf("passkey: RP ID %q, want %q", rp, p.rpID)
	}
	user, err := base64.RawURLEncoding.DecodeString(o.User.ID)
	if err != nil {
		return nil, fmt.Errorf("passkey: user.id: %w", err)
	}
	p.mu.Lock()
	p.user = user
	ad, err := p.authData(true)
	p.mu.Unlock()
	if err != nil {
		return nil, err
	}
	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"id": B64u(p.id), "rawId": B64u(p.id), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    B64u(p.clientData("webauthn.create", o.Challenge)),
			"attestationObject": B64u(att),
			"transports":        []string{"internal"},
		},
		"clientExtensionResults": map[string]any{},
	}, nil
}

// Assertion is the raw parts of an assertion.
type Assertion struct {
	CredentialID, AuthenticatorData, ClientDataJSON, Signature, UserHandle []byte
}

// Assert answers request options.
func (p *Passkey) Assert(options []byte) (Assertion, error) {
	o, err := parseWebAuthnOptions(options)
	if err != nil {
		return Assertion{}, err
	}
	if rp := o.RPID; rp != "" && rp != p.rpID {
		return Assertion{}, fmt.Errorf("passkey: RP ID %q, want %q", rp, p.rpID)
	}
	cd := p.clientData("webauthn.get", o.Challenge)
	p.mu.Lock()
	ad, err := p.authData(false)
	user := p.user
	p.mu.Unlock()
	if err != nil {
		return Assertion{}, err
	}
	h := sha256.Sum256(cd)
	d := sha256.Sum256(slices.Concat(ad, h[:]))
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, d[:])
	if err != nil {
		return Assertion{}, err
	}
	return Assertion{CredentialID: p.id, AuthenticatorData: ad, ClientDataJSON: cd, Signature: sig, UserHandle: user}, nil
}

// JSON is the AuthenticationResponseJSON of an assertion.
func (a Assertion) JSON() map[string]any {
	resp := map[string]any{
		"clientDataJSON": B64u(a.ClientDataJSON), "authenticatorData": B64u(a.AuthenticatorData),
		"signature": B64u(a.Signature),
	}
	if len(a.UserHandle) > 0 {
		resp["userHandle"] = B64u(a.UserHandle)
	}
	return map[string]any{
		"id": B64u(a.CredentialID), "rawId": B64u(a.CredentialID), "type": "public-key", "response": resp,
		"clientExtensionResults": map[string]any{},
	}
}
