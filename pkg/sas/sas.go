// Package sas derives the short authentication string (SAS) that `kelso-broker join` prints, and binds the broker's
// sealing key to its identity key (06 Registration, 06 Putting a credential in).
//
// The string covers the broker identity key **and** its X25519 sealing key, the gateway identity hash the broker
// joined under (gid = SHA-256 of the gateway identity public key, pkg/gatewayid; ADR-0025) and the join token id.
// Comparing the string `kelso-broker join` printed with one the client computes itself therefore pins the exact key
// a credential is sealed to. The gateway's TLS key is deliberately not an input: certificate renewals replace it,
// and the string must stay the same across them.
//
// A client (the CLI) always recomputes the string from the raw values (OpenAPI SealTarget / Broker: identity_pub,
// sealing_pub, join_token_id and join_gid), after checking that join_gid is the gateway identity it pinned or an
// ancestor of it on a verified rotation chain (pkg/gatewayid.VerifyChain). It never trusts a string the gateway
// computed (RegisterResult.sas and Broker.sas are display only).
//
// In addition, the broker signs SealingKeyMessage(sealing_pub) with its Ed25519 identity key
// (RegisterRequest.sealing_pub_sig); the gateway checks it at registration and clients check it before sealing, so a
// sealing key is only ever accepted together with the identity key that vouches for it.
//
// Derive's signature and SealingKeyMessage are a public contract (docs/design/36-contracts.md); the derivation is
// fixed by the vectors in api/testvectors/sas.json, shared with the TypeScript tests.
package sas

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"strings"
)

// Tag is the domain-separation prefix of the SAS digest.
// v2 (ADR-0025) replaced the gateway SPKI hash input with the gateway identity hash; the tag change keeps a v1
// string from matching a v2 one even where the 32-byte inputs coincide.
const Tag = "kelso-sas-v2"

// Format: Bits bits of the digest in Crockford base32, Groups groups of GroupLen characters joined by "-", e.g.
// "7K2QX-M4D9R-0TZ8A-JW3PF". 100 bits keep a second-preimage search (a compromised gateway grinding broker keys
// until the string matches the one the real broker printed) out of reach.
const (
	Bits     = 100
	GroupLen = 5
	Groups   = 4
)

const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32: no I, L, O, U

// ErrInput is returned for keys or hashes of the wrong size or an empty join token id.
var ErrInput = errors.New("sas: invalid input")

// Derive returns the short authentication string for a broker identity public key (Ed25519, 32 bytes), its sealing
// public key (X25519, 32 bytes), the gateway identity hash the broker joined under (gid, the SHA-256 of the gateway
// identity public key: the join token's gateway_identity, stored as join_gid) and the join token id:
//
//	digest = SHA-256("kelso-sas-v2" ‖ frame(identity_pub) ‖ frame(sealing_pub) ‖ frame(gateway_identity_sha256) ‖ frame(join_token_id))
//	frame(x) = uint32_be(len(x)) ‖ x
//	sas = the first 100 bits of digest in Crockford base32, as four dash-separated groups of five
func Derive(identityPub, sealingPub, gatewayIdentitySHA256 []byte, joinTokenID string) (string, error) {
	if len(identityPub) != 32 || len(sealingPub) != 32 || len(gatewayIdentitySHA256) != 32 || joinTokenID == "" ||
		len(joinTokenID) > 256 {
		return "", ErrInput
	}
	return derive(Tag, identityPub, sealingPub, gatewayIdentitySHA256, joinTokenID), nil
}

// HostTag separates the string of a browser host from a broker's: a browser host has no sealing key, and its string
// never matches a broker's, even for the same identity key.
const HostTag = "kelso-sas-browser-host-v1"

// DeriveHost returns the short authentication string of a browser host (38 Enrolment): Derive under HostTag, with an
// empty sealing key. A person compares it before approving a host that registered with a token to paste.
func DeriveHost(identityPub, gatewayIdentitySHA256 []byte, joinTokenID string) (string, error) {
	if len(identityPub) != 32 || len(gatewayIdentitySHA256) != 32 || joinTokenID == "" || len(joinTokenID) > 256 {
		return "", ErrInput
	}
	return derive(HostTag, identityPub, nil, gatewayIdentitySHA256, joinTokenID), nil
}

// derive is Derive under any tag (the test derives the v1 form to show the two never collide).
func derive(tag string, identityPub, sealingPub, gatewayIdentitySHA256 []byte, joinTokenID string) string {
	h := sha256.New()
	h.Write([]byte(tag))
	for _, f := range [][]byte{identityPub, sealingPub, gatewayIdentitySHA256, []byte(joinTokenID)} {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(f)))) //nolint:gosec // bounded above
		h.Write(f)
	}
	d := h.Sum(nil)
	var sb strings.Builder
	for i := range Bits / 5 {
		if i > 0 && i%GroupLen == 0 {
			sb.WriteByte('-')
		}
		// 5-bit group i, most significant bit first.
		bit := i * 5
		v := (uint16(d[bit/8])<<8 | uint16(d[bit/8+1])) >> (11 - bit%8) & 0x1f
		sb.WriteByte(alphabet[v])
	}
	return sb.String()
}

// Normalize maps a string a person typed to the canonical form: upper case, separators and spaces removed, the
// Crockford look-alikes I and L read as 1 and O as 0. It returns "" if anything else remains.
func Normalize(s string) string {
	var sb strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch {
		case r == '-' || r == ' ':
			continue
		case r == 'I' || r == 'L':
			r = '1'
		case r == 'O':
			r = '0'
		case !strings.ContainsRune(alphabet, r):
			return ""
		}
		sb.WriteRune(r)
	}
	if sb.Len() != Bits/5 {
		return ""
	}
	return sb.String()
}

// Equal reports whether two strings denote the same SAS after Normalize, in constant time.
func Equal(a, b string) bool {
	na, nb := Normalize(a), Normalize(b)
	return na != "" && subtle.ConstantTimeCompare([]byte(na), []byte(nb)) == 1
}

// SealingKeyTag is the domain-separation prefix of the message the identity key signs over the sealing key.
const SealingKeyTag = "kelso-sealing-key-v1"

// SealingKeyMessage returns the bytes the broker signs with its identity key (pure Ed25519) to vouch for its sealing
// key: "kelso-sealing-key-v1" ‖ uint32_be(len(sealing_pub)) ‖ sealing_pub.
func SealingKeyMessage(sealingPub []byte) []byte {
	b := make([]byte, 0, len(SealingKeyTag)+4+len(sealingPub))
	b = append(b, SealingKeyTag...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(sealingPub))) //nolint:gosec // a 32-byte key; len fits in uint32
	return append(b, sealingPub...)
}

// VerifySealingKey reports whether sig is the identity key's Ed25519 signature over SealingKeyMessage(sealingPub)
// (RegisterRequest.sealing_pub_sig). Clients check it before sealing to a broker.
func VerifySealingKey(identityPub, sealingPub, sig []byte) bool {
	return len(identityPub) == ed25519.PublicKeySize && len(sealingPub) == 32 &&
		ed25519.Verify(identityPub, SealingKeyMessage(sealingPub), sig)
}
