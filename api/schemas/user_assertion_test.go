package schemas_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"maps"
	"math/big"
	"os"
	"regexp"
	"slices"
	"testing"

	"viakelso.com/kelso/api/schemas"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite api/testvectors/user-assertion.json with new keys")

const assertionVectors = "../testvectors/user-assertion.json"

type assertionCase struct {
	Name      string `json:"name"`
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
	Valid     bool   `json:"valid"`
	Detail    string `json:"detail,omitempty"` // of assertion_invalid
	// Schema is whether the schema alone accepts it: the rest needs the key, the client, the issuer or the clock.
	Schema bool `json:"schema"`
}

type assertionFile struct {
	Description string              `json:"description"`
	Client      string              `json:"client"`
	Issuer      string              `json:"issuer"`
	Now         int64               `json:"now"`
	Keys        []map[string]string `json:"keys"`
	ManageKeys  []map[string]string `json:"manage_keys"`
	Cases       []assertionCase     `json:"cases"`
	Replay      []replayStep        `json:"replay"`
}

// replayStep is one case of a sequence that one gateway gets, with what it answers then.
type replayStep struct {
	Case   string `json:"case"`
	Valid  bool   `json:"valid"`
	Detail string `json:"detail,omitempty"`
}

var b64 = base64.RawURLEncoding

// checkAssertion follows the profile's table in design 37 and returns the detail of the refusal, "" for none. used is the
// gateway's memory of jti by client.
func checkAssertion(f assertionFile, c assertionCase, used map[string]bool) string {
	var h map[string]any
	raw, err := b64.DecodeString(c.Protected)
	if err != nil || json.Unmarshal(raw, &h) != nil {
		return "claims"
	}
	if h["typ"] != "kelso-user-assertion-v1+jwt" {
		return "typ"
	}
	if h["alg"] != "ES256" && h["alg"] != "EdDSA" {
		return "alg"
	}
	i := slices.IndexFunc(f.Keys, func(k map[string]string) bool { return k["kid"] == h["kid"] })
	if i < 0 {
		return "kid"
	}
	if len(h) != 3 {
		return "claims"
	}
	sig, err := b64.DecodeString(c.Signature)
	if err != nil || !verifies(f.Keys[i], h["alg"].(string), c.Protected+"."+c.Payload, sig) {
		return "signature"
	}
	payload, err := b64.DecodeString(c.Payload)
	if err != nil {
		return "claims"
	}
	var claims map[string]any
	d := json.NewDecoder(bytes.NewReader(payload))
	d.UseNumber()
	if d.Decode(&claims) != nil {
		return "claims"
	}
	known := []string{"iss", "aud", "sub", "wsp", "scope", "iat", "exp", "jti"}
	for k := range maps.Keys(claims) {
		if !slices.Contains(known, k) {
			return "claims"
		}
	}
	str := func(k string) string { s, _ := claims[k].(string); return s }
	num := func(k string) int64 { n, _ := claims[k].(json.Number); v, _ := n.Int64(); return v }
	match := func(k, re string) bool { return regexp.MustCompile(re).MatchString(str(k)) }
	switch {
	case str("iss") != f.Client:
		return "iss"
	case str("aud") != f.Issuer:
		return "aud"
	case !match("sub", `^[A-Za-z0-9_-][A-Za-z0-9._~:|-]{0,127}$`):
		return "sub"
	case !match("wsp", `^wsp_[a-z2-7]{26}$`):
		return "wsp"
	case !match("scope", `^[a-z_]+:[a-z_]+( [a-z_]+:[a-z_]+)*$`):
		return "scope"
	case num("iat") == 0 || num("iat") > f.Now+5:
		return "iat"
	case num("exp") <= num("iat") || num("exp") > num("iat")+300 || num("exp") <= f.Now-5:
		return "exp"
	case !match("jti", `^[!-~]{16,256}$`), used[f.Client+" "+str("jti")]:
		return "jti"
	}
	used[f.Client+" "+str("jti")] = true
	return ""
}

func verifies(k map[string]string, alg, input string, sig []byte) bool {
	x, _ := b64.DecodeString(k["x"])
	if alg == "EdDSA" {
		return k["crv"] == "Ed25519" && len(x) == ed25519.PublicKeySize && ed25519.Verify(x, []byte(input), sig)
	}
	y, _ := b64.DecodeString(k["y"])
	if k["crv"] != "P-256" || len(sig) != 64 {
		return false
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
	sum := sha256.Sum256([]byte(input))
	return err == nil && ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// Each vector is accepted or refused with the detail it names by the profile's rules, and the schema refuses exactly the
// ones it can judge. The gateway's check has to reproduce the file; a rule that drifts from design 37 fails here first.
func TestUserAssertionVectors(t *testing.T) {
	if *updateVectors {
		writeAssertionVectors(t)
	}
	raw, err := os.ReadFile(assertionVectors)
	if err != nil {
		t.Fatal(err)
	}
	var f assertionFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	s := compileDoc(t, "user-assertion.v1.json", schemas.UserAssertionV1)
	details := map[string]bool{}
	for _, c := range f.Cases {
		if got := checkAssertion(f, c, map[string]bool{}); got != c.Detail || c.Valid != (got == "") {
			t.Errorf("%s: refused for %q, the vector says valid=%v %q", c.Name, got, c.Valid, c.Detail)
		}
		h, _ := b64.DecodeString(c.Protected)
		p, _ := b64.DecodeString(c.Payload)
		if err := validate(s, `{"header":`+string(h)+`,"claims":`+string(p)+`}`); (err == nil) != c.Schema {
			t.Errorf("%s: the schema says %v, the vector says accepted=%v", c.Name, err, c.Schema)
		}
		details[c.Detail] = true
	}
	used, replayed := map[string]bool{}, false
	for i, r := range f.Replay {
		c := slices.IndexFunc(f.Cases, func(c assertionCase) bool { return c.Name == r.Case })
		if c < 0 {
			t.Fatalf("replay step %d: no case %q", i+1, r.Case)
		}
		if got := checkAssertion(f, f.Cases[c], used); got != r.Detail || r.Valid != (got == "") {
			t.Errorf("replay step %d, %s: refused for %q, the vector says valid=%v %q", i+1, r.Case, got, r.Valid, r.Detail)
		}
		replayed = replayed || f.Cases[c].Valid && !r.Valid
	}
	if !replayed {
		t.Error("no assertion is refused in the sequence that is valid by itself")
	}
	for _, d := range []string{"", "typ", "alg", "kid", "signature", "claims", "iss", "aud", "sub", "wsp", "scope", "iat", "exp", "jti"} {
		if !details[d] {
			t.Errorf("no vector with detail %q", d)
		}
	}
}

func writeAssertionVectors(t *testing.T) {
	t.Helper()
	ecKey := func() (*ecdsa.PrivateKey, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := k.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		return k, pt
	}
	act, actPt := ecKey()
	manage, managePt := ecKey()
	stranger, _ := ecKey()
	edPub, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const now = 1800000000
	f := assertionFile{
		Description: "User assertions, profile v1 (docs/design/37-managed-workspaces.md, Acting for a user). Each case is a compact " +
			"JWS in its three parts; join them with dots. Checked at now, by the client and issuer named here, against keys, the act " +
			"set; manage_keys are the app's other set, which signs no assertion. Each case is for a gateway that has seen none " +
			"before. valid=false must be refused with assertion_invalid and this detail. schema: what " +
			"api/schemas/user-assertion.v1.json says of {header, claims}. replay is a sequence for one gateway, which has to " +
			"remember each jti it accepted. An unknown workspace or user isn't a fault of the assertion, and isn't here.",
		Client: "app_aaaaaaaaaaaaaaaaaaaaaaaaaa", Issuer: "https://kelso.example", Now: now,
		Keys: []map[string]string{
			{"kty": "EC", "crv": "P-256", "kid": "act-1", "x": b64.EncodeToString(actPt[1:33]), "y": b64.EncodeToString(actPt[33:])},
			{"kty": "OKP", "crv": "Ed25519", "kid": "act-2", "x": b64.EncodeToString(edPub)},
		},
		ManageKeys: []map[string]string{
			{"kty": "EC", "crv": "P-256", "kid": "manage-1", "x": b64.EncodeToString(managePt[1:33]), "y": b64.EncodeToString(managePt[33:])},
		},
	}
	signer := act
	sign := func(alg, input string) []byte {
		if alg == "EdDSA" {
			sig, err := ed.Sign(nil, []byte(input), crypto.Hash(0))
			if err != nil {
				t.Fatal(err)
			}
			return sig
		}
		sum := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, signer, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
	add := func(name, detail string, schema bool, edit func(h, c map[string]any)) {
		h := map[string]any{"typ": "kelso-user-assertion-v1+jwt", "alg": "ES256", "kid": "act-1"}
		c := map[string]any{"iss": f.Client, "sub": "u_81c7", "aud": f.Issuer, "wsp": "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb",
			"scope": "ops:read ops:write", "iat": now, "exp": now + 60, "jti": "KELSOCANARY-assertion-" + name}
		if edit != nil {
			edit(h, c)
		}
		hb, _ := json.Marshal(h)
		cb, _ := json.Marshal(c)
		v := assertionCase{Name: name, Protected: b64.EncodeToString(hb), Payload: b64.EncodeToString(cb),
			Valid: detail == "", Detail: detail, Schema: schema}
		alg, _ := h["alg"].(string)
		v.Signature = b64.EncodeToString(sign(alg, v.Protected+"."+v.Payload))
		f.Cases = append(f.Cases, v)
	}
	addBy := func(k *ecdsa.PrivateKey, name, detail string, edit func(h, c map[string]any)) {
		signer = k
		add(name, detail, true, edit)
		signer = act
	}
	set := func(k string, v any) func(h, c map[string]any) { return func(_, c map[string]any) { c[k] = v } }
	head := func(k string, v any) func(h, c map[string]any) { return func(h, _ map[string]any) { h[k] = v } }
	add("es256", "", true, nil)
	add("eddsa", "", true, func(h, _ map[string]any) { h["alg"], h["kid"] = "EdDSA", "act-2" })
	add("longest", "", true, set("exp", now+300))
	add("clock-ahead-5s", "", true, func(_, c map[string]any) { c["iat"], c["exp"] = now+5, now+65 })
	add("expired-within-allowance", "", true, func(_, c map[string]any) { c["iat"], c["exp"] = now-60, now-4 })
	add("typ-jwt", "typ", false, head("typ", "JWT"))
	add("typ-next-version", "typ", false, head("typ", "kelso-user-assertion-v2+jwt"))
	add("alg-none", "alg", false, head("alg", "none"))
	add("alg-hs256", "alg", false, head("alg", "HS256"))
	add("kid-unknown", "kid", true, head("kid", "act-9"))
	addBy(manage, "manage-key", "kid", head("kid", "manage-1"))
	addBy(manage, "manage-key-as-act-key", "signature", nil)
	addBy(stranger, "signature-of-another-key", "signature", nil)
	add("kid-missing", "kid", false, func(h, _ map[string]any) { delete(h, "kid") })
	add("header-member-unknown", "claims", false, head("jku", "https://keys.example"))
	add("alg-of-another-key", "signature", true, head("alg", "EdDSA"))
	add("signature-of-another-payload", "signature", true, nil)
	last := &f.Cases[len(f.Cases)-1]
	last.Signature = f.Cases[0].Signature
	add("claim-unknown", "claims", false, set("act", map[string]any{"sub": "u_2"}))
	add("client-authentication-claims", "wsp", false, func(_, c map[string]any) { delete(c, "wsp"); delete(c, "scope") })
	add("iss-another-app", "iss", true, set("iss", "app_cccccccccccccccccccccccccc"))
	add("aud-token-endpoint", "aud", true, set("aud", f.Issuer+"/oauth2/token"))
	add("aud-list", "aud", false, set("aud", []string{f.Issuer}))
	add("sub-missing", "sub", false, func(_, c map[string]any) { delete(c, "sub") })
	add("sub-email", "sub", false, set("sub", "person@example.com"))
	add("wsp-external-id", "wsp", false, set("wsp", "customer-7"))
	add("scope-missing", "scope", false, func(_, c map[string]any) { delete(c, "scope") })
	add("scope-two-spaces", "scope", false, set("scope", "ops:read  ops:write"))
	add("iat-ahead-6s", "iat", true, func(_, c map[string]any) { c["iat"], c["exp"] = now+6, now+66 })
	add("iat-text", "iat", false, set("iat", "1800000000"))
	add("exp-301s", "exp", true, set("exp", now+301))
	add("exp-before-iat", "exp", true, set("exp", now-1))
	add("expired", "exp", true, func(_, c map[string]any) { c["iat"], c["exp"] = now-60, now-5 })
	add("jti-short", "jti", false, set("jti", "short"))
	add("jti-of-es256", "", true, func(_, c map[string]any) { c["sub"], c["iat"], c["jti"] = "u_2", now+1, "KELSOCANARY-assertion-es256" })
	f.Replay = []replayStep{{Case: "es256", Valid: true}, {Case: "es256", Detail: "jti"}, {Case: "jti-of-es256", Detail: "jti"},
		{Case: "eddsa", Valid: true}, {Case: "es256", Detail: "jti"}}
	out, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(assertionVectors, append(out, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}
