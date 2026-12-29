package tokens

import (
	"crypto"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
)

// Client authentication for registered apps (ADR-0031 §2): private_key_jwt (RFC 7523 §2.2, as profiled for OAuth
// client authentication by RFC 7521 §4.2) and nothing else. No shared secrets and no HMAC: the app proves itself
// with a signature under a public key the admin registered, in the package's two algorithms (ES256 and EdDSA).
//
// The assertion's audience must be kelso's issuer identifier and nothing else: not the token endpoint URL, not a
// list with other members. That closes audience confusion between authorization servers (the reason the current
// update of RFC 7523 narrows aud to the issuer). Its lifetime is at most MaxClientAssertionTTL and its jti is
// single-use (the caller records it until exp; see the apps package).
//
// Parsing and verification are split, because the key set is the client's, and which client it is comes from the
// unverified iss: ParseClientAssertion checks the shape and returns the claimed client id; Verify checks the
// signature with that client's keys and the claims against the issuer and the clock. Nothing is trusted before
// Verify returns nil.

// ClientAssertionType is the client_assertion_type of private_key_jwt (RFC 7523 §2.2).
const ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// MaxClientAssertionTTL is the longest an assertion may be valid (exp - now, and exp - iat when iat is sent).
const MaxClientAssertionTTL = 5 * time.Minute

// Limits on a registered key set.
const (
	maxClientKeys = 10
	maxJWKSLen    = 16 << 10
	maxClaimLen   = 256
)

// Errors of client authentication. They name the failing check, never a value from the assertion.
var (
	// ErrClientAssertion is every refusal of an assertion's shape, signature or claims.
	ErrClientAssertion = errors.New("tokens: invalid client assertion")
	// ErrClientKeyUnknown means the assertion names a key the set doesn't hold; a caller with a JWKS URL may
	// refetch the set once and verify again.
	ErrClientKeyUnknown = errors.New("tokens: client assertion key unknown")
	// ErrClientJWKS is every refusal of a registered key set.
	ErrClientJWKS = errors.New("tokens: invalid client key set")
)

// ClientKeys is an app's parsed public key set: each key under its kid. Only public EC P-256 and Ed25519 keys are
// held; a set with a symmetric ("oct") key, a private member, another key type or a duplicate kid is refused whole.
type ClientKeys struct {
	keys map[string]crypto.PublicKey
}

// Len is the number of keys in the set.
func (k ClientKeys) Len() int { return len(k.keys) }

// PublicClientKey is one key of a set as the audit log records it (app.keys_seen): its kid, RFC 7638 thumbprint
// and public JWK (without kid).
type PublicClientKey struct {
	Kid string
	JKT string
	JWK map[string]string
}

// Public lists the set's keys in kid order.
func (k ClientKeys) Public() []PublicClientKey {
	out := make([]PublicClientKey, 0, len(k.keys))
	for _, kid := range slices.Sorted(maps.Keys(k.keys)) {
		pub := k.keys[kid]
		// ParseClientJWKS holds only keys publicJWK and Thumbprint take.
		j, err := publicJWK(pub)
		if err != nil {
			continue
		}
		tp, err := Thumbprint(pub)
		if err != nil {
			continue
		}
		out = append(out, PublicClientKey{Kid: kid, JKT: tp, JWK: j})
	}
	return out
}

// lookup returns the key for kid; a header without kid selects the only key of a one-key set.
func (k ClientKeys) lookup(kid string) (crypto.PublicKey, bool) {
	if kid == "" {
		if len(k.keys) != 1 {
			return nil, false
		}
		for _, pub := range k.keys {
			return pub, true
		}
	}
	pub, ok := k.keys[kid]
	return pub, ok
}

// ParseClientJWKS parses a registered JWKS ({"keys": [...]}, RFC 7517 §5). Every key needs a kid that is unique in
// the set; use, when present, must be "sig"; alg, when present, must be the key type's algorithm. A key the
// package can't verify with is an error, not skipped, so the admin learns at registration that a key won't work.
func ParseClientJWKS(raw []byte) (ClientKeys, error) {
	if len(raw) == 0 || len(raw) > maxJWKSLen {
		return ClientKeys{}, ErrClientJWKS
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := strictJSON(raw, &set); err != nil {
		return ClientKeys{}, ErrClientJWKS
	}
	if len(set.Keys) == 0 || len(set.Keys) > maxClientKeys {
		return ClientKeys{}, ErrClientJWKS
	}
	out := ClientKeys{keys: make(map[string]crypto.PublicKey, len(set.Keys))}
	for _, rk := range set.Keys {
		var meta struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
		}
		if err := json.Unmarshal(rk, &meta); err != nil {
			return ClientKeys{}, ErrClientJWKS
		}
		if meta.Kty == "oct" || !clientIdent(meta.Kid) {
			return ClientKeys{}, ErrClientJWKS
		}
		if _, dup := out.keys[meta.Kid]; dup {
			return ClientKeys{}, ErrClientJWKS
		}
		if meta.Use != "" && meta.Use != "sig" {
			return ClientKeys{}, ErrClientJWKS
		}
		pub, err := ParseJWK(rk)
		if err != nil {
			return ClientKeys{}, ErrClientJWKS
		}
		alg, err := algFor(pub)
		if err != nil || (meta.Alg != "" && meta.Alg != alg) {
			return ClientKeys{}, ErrClientJWKS
		}
		out.keys[meta.Kid] = pub
	}
	return out, nil
}

// clientIdent reports whether s is a non-empty identifier of at most maxClaimLen printable ASCII characters.
func clientIdent(s string) bool {
	if s == "" || len(s) > maxClaimLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// ClientAssertion is a parsed, not yet verified, client assertion.
type ClientAssertion struct {
	// ClientID is the claimed client (iss, equal to sub). It is a lookup key only until Verify returns nil.
	ClientID string
	// KeyID is the header's kid ("" when absent).
	KeyID string

	j      *jws
	claims assertionClaims
}

type assertionClaims struct {
	Iss string          `json:"iss"`
	Sub string          `json:"sub"`
	Aud json.RawMessage `json:"aud"`
	Jti string          `json:"jti"`
	Exp *int64          `json:"exp"`
	Iat *int64          `json:"iat"`
	Nbf *int64          `json:"nbf"`
}

// ParseClientAssertion checks a client assertion's type and shape (RFC 7523 §3, items 1, 2 and 4–7 as far as they
// need no key or clock) and returns it with its claimed client. HMAC, "none", RSA and every header that points at a
// key elsewhere are refused here.
func ParseClientAssertion(assertionType, assertion string) (*ClientAssertion, error) {
	if assertionType != ClientAssertionType {
		return nil, ErrClientAssertion
	}
	j, err := parseJWS(assertion)
	if err != nil || j.header.JWK != nil {
		return nil, ErrClientAssertion
	}
	// A DPoP proof, an access token or an actor token is not a client assertion (RFC 8725 §3.11).
	if t := j.header.Typ; t != "" && !strings.EqualFold(t, "JWT") {
		return nil, ErrClientAssertion
	}
	if j.header.Kid != "" && !clientIdent(j.header.Kid) {
		return nil, ErrClientAssertion
	}
	var c assertionClaims
	if err := strictJSON(j.payload, &c); err != nil {
		return nil, ErrClientAssertion
	}
	if !clientIdent(c.Iss) || c.Sub != c.Iss || !clientIdent(c.Jti) || c.Exp == nil || c.Aud == nil {
		return nil, ErrClientAssertion
	}
	return &ClientAssertion{ClientID: c.Iss, KeyID: j.header.Kid, j: j, claims: c}, nil
}

// Verify checks the signature with the client's keys and the claims: aud is exactly issuer, exp is in the future
// and at most MaxClientAssertionTTL ahead (and after iat by at most as much), and iat and nbf, when sent, are not
// in the future. ErrClientKeyUnknown means the kid isn't in keys; any other failure is ErrClientAssertion.
func (a *ClientAssertion) Verify(keys ClientKeys, issuer string, now time.Time) error {
	pub, ok := keys.lookup(a.KeyID)
	if !ok {
		return ErrClientKeyUnknown
	}
	if err := a.j.verify(pub); err != nil {
		return ErrClientAssertion
	}
	if issuer == "" || !audienceIs(a.claims.Aud, issuer) {
		return ErrClientAssertion
	}
	exp := time.Unix(*a.claims.Exp, 0)
	if !now.Before(exp) || exp.Sub(now) > MaxClientAssertionTTL+proofFutureMax {
		return ErrClientAssertion
	}
	if a.claims.Iat != nil {
		iat := time.Unix(*a.claims.Iat, 0)
		if iat.After(now.Add(proofFutureMax)) || exp.Sub(iat) > MaxClientAssertionTTL {
			return ErrClientAssertion
		}
	}
	if a.claims.Nbf != nil && time.Unix(*a.claims.Nbf, 0).After(now.Add(proofFutureMax)) {
		return ErrClientAssertion
	}
	return nil
}

// Expiry is the assertion's exp: until when its jti must be remembered.
func (a *ClientAssertion) Expiry() time.Time { return time.Unix(*a.claims.Exp, 0) }

// JTIHash is SHA-256 of the jti: the replay record's key (the jti itself is never stored).
func (a *ClientAssertion) JTIHash() []byte {
	h := sha256.Sum256([]byte(a.claims.Jti))
	return h[:]
}

// audienceIs reports whether aud is exactly want: the string, or an array holding only that string.
func audienceIs(raw json.RawMessage, want string) bool {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s == want
	}
	var list []string
	if json.Unmarshal(raw, &list) != nil {
		return false
	}
	return len(list) == 1 && slices.Equal(list, []string{want})
}
