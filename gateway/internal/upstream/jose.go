package upstream

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"viakelso.com/kelso/pkg/evidence"
)

// The JOSE the relying party needs is pkg/evidence's, the one implementation that offline verification also uses, so a
// key or ID token the gateway accepts online parses and verifies the same way offline: the JWK rules (public signing
// keys only, RSA within evidence's bounds, no duplicate members), the strict compact JWS (an allow-listed algorithm, an
// allow-listed header, no crit, no duplicate claims) and the signature. What stays here is the relying party's own: the
// key as published (for upstream.key_seen), the key choice for a token, and the claims a sign-in shows but nothing
// verifies (email, name).

// key is a provider signing key parsed from its JWK, with the member object as published, which upstream.key_seen
// records.
type key struct {
	evidence.UpstreamKey
	raw json.RawMessage
}

// parseKey parses one public signing JWK (evidence.ParseUpstreamKey); a key it refuses is skipped, never used.
func parseKey(raw json.RawMessage) (key, error) {
	k, err := evidence.ParseUpstreamKey(raw)
	if err != nil {
		return key{}, err
	}
	return key{UpstreamKey: k, raw: append(json.RawMessage(nil), raw...)}, nil
}

// claims are an ID token's verified claims (evidence.IDTokenClaims) and the display-only ones a sign-in shows.
type claims struct {
	evidence.IDTokenClaims
	Email string
	Name  string
}

var errToken = errors.New("upstream: malformed ID token")

// displayClaims decodes email and name from the payload of a compact JWS that evidence.ParseIDToken accepted. They
// are shown, never matched on (users are matched by iss and sub only).
func displayClaims(compact string) (email, name string, err error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return "", "", errToken
	}
	pb, err := b64(parts[1])
	if err != nil {
		return "", "", errToken
	}
	var d struct {
		Email json.RawMessage `json:"email"`
		Name  json.RawMessage `json:"name"`
	}
	if err := json.Unmarshal(pb, &d); err != nil {
		return "", "", errToken
	}
	// A claim of another type than a string is dropped: it is display only.
	_ = json.Unmarshal(d.Email, &email)
	_ = json.Unmarshal(d.Name, &name)
	return email, name, nil
}

func b64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "=+/") {
		return nil, errors.New("not base64url without padding")
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func b64e(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
