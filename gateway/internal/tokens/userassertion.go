package tokens

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// GrantUserAssertion exchanges a managing app's statement for a user's DPoP-bound token (37 Profile v1).
const GrantUserAssertion = "urn:ietf:params:oauth:grant-type:jwt-bearer"
const UserAssertionType = "kelso-user-assertion-v1+jwt"

// UserAssertion is untrusted until Verify succeeds. Refusals name a profile field, never its value.
type UserAssertion struct {
	KeyID     string
	Workspace ids.WorkspaceID
	External  string
	Scopes    []string
	j         *jws
	claims    map[string]json.RawMessage
}

var assertionExternal = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._~:|-]{0,127}$`)
var assertionScope = regexp.MustCompile(`^[a-z_]+:[a-z_]+( [a-z_]+:[a-z_]+)*$`)

// ParseUserAssertion checks the closed header and decodes the claims. It trusts no key supplied by the caller.
func ParseUserAssertion(token string) (*UserAssertion, error) {
	fail := func(field string) (*UserAssertion, error) { return nil, errors.New(field) }
	if len(token) == 0 || len(token) > maxJWSLen || strings.Count(token, ".") != 2 {
		return fail("claims")
	}
	raw, err := b64.DecodeString(strings.SplitN(token, ".", 2)[0])
	if err != nil {
		return fail("claims")
	}
	var h map[string]json.RawMessage
	if strictJSON(raw, &h) != nil || h == nil {
		return fail("claims")
	}
	str := func(k string) string { var v string; _ = json.Unmarshal(h[k], &v); return v }
	if str("typ") != UserAssertionType {
		return fail("typ")
	}
	if str("alg") != AlgES256 && str("alg") != AlgEdDSA {
		return fail("alg")
	}
	if !clientIdent(str("kid")) {
		return fail("kid")
	}
	if len(h) != 3 {
		return fail("claims")
	}
	j, err := parseJWS(token)
	if err != nil {
		return fail("claims")
	}
	var c map[string]json.RawMessage
	if strictJSON(j.payload, &c) != nil || c == nil {
		return fail("claims")
	}
	return &UserAssertion{KeyID: j.header.Kid, j: j, claims: c}, nil
}

func (a *UserAssertion) text(k string) string {
	var s string
	_ = json.Unmarshal(a.claims[k], &s)
	return s
}
func (a *UserAssertion) number(k string) (int64, bool) {
	var n int64
	raw, ok := a.claims[k]
	valid := ok && string(raw) != "null" && json.Unmarshal(raw, &n) == nil
	return n, valid
}

// Verify checks the registered act keys, authenticated app, issuer and clock. Replay is spent separately and durably.
func (a *UserAssertion) Verify(keys ClientKeys, client, issuer string, now time.Time) error {
	fail := func(field string) error { return errors.New(field) }
	key, ok := keys.keys[a.KeyID]
	if !ok {
		return fail("kid")
	}
	if a.j.verify(key) != nil {
		return fail("signature")
	}
	for k := range a.claims {
		switch k {
		case "iss", "sub", "aud", "wsp", "scope", "iat", "exp", "jti":
		default:
			return fail("claims")
		}
	}
	iat, hasIat := a.number("iat")
	exp, hasExp := a.number("exp")
	switch {
	case a.text("iss") != client:
		return fail("iss")
	case a.text("aud") != issuer:
		return fail("aud")
	case !assertionExternal.MatchString(a.text("sub")):
		return fail("sub")
	case ids.Check(ids.PrefixWorkspace, a.text("wsp")) != nil:
		return fail("wsp")
	case len(a.text("scope")) > 2048 || !assertionScope.MatchString(a.text("scope")):
		return fail("scope")
	case !hasIat || iat < 0 || iat > now.Add(proofFutureMax).Unix():
		return fail("iat")
	case !hasExp || exp <= iat || exp-iat > 300 || exp <= now.Add(-proofFutureMax).Unix():
		return fail("exp")
	case len(a.text("jti")) < 16 || !clientIdent(a.text("jti")):
		return fail("jti")
	}
	a.Workspace = ids.WorkspaceID(a.text("wsp"))
	a.External = a.text("sub")
	a.Scopes = strings.Split(a.text("scope"), " ")
	return nil
}

func (a *UserAssertion) JTIHash() []byte   { h := sha256.Sum256([]byte(a.text("jti"))); return h[:] }
func (a *UserAssertion) Expiry() time.Time { n, _ := a.number("exp"); return time.Unix(n, 0) }
