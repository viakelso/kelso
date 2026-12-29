package upstream

import (
	"encoding/base64"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/evidence"
)

func seg(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// The relying party parses ID tokens with pkg/evidence, so what offline verification refuses the gateway refuses
// online too: no algorithm outside the allow-list, no header member outside evidence's allow-list, no crit, no
// duplicate members, no oversized token.
func TestIDTokensParseAsOfflineVerificationDoes(t *testing.T) {
	body := seg(`{"iss":"https://op.example","sub":"alice","aud":"kelso","exp":2000000000,"iat":1900000000,"email":"a@corp.example"}`)
	sig := seg("signature")
	ok := seg(`{"alg":"ES256","kid":"k1"}`) + "." + body + "." + sig
	tok, err := evidence.ParseIDToken(ok)
	if err != nil || tok.Alg != "ES256" || tok.Kid != "k1" || tok.Claims.Sub != "alice" {
		t.Fatalf("valid token: %+v %v", tok, err)
	}
	if email, _, err := displayClaims(ok); err != nil || email != "a@corp.example" {
		t.Fatalf("display claims %q %v", email, err)
	}
	for name, compact := range map[string]string{
		"alg none":              seg(`{"alg":"none"}`) + "." + body + ".",
		"HS256":                 seg(`{"alg":"HS256"}`) + "." + body + "." + sig,
		"RS512":                 seg(`{"alg":"RS512"}`) + "." + body + "." + sig,
		"crit":                  seg(`{"alg":"ES256","crit":["exp"]}`) + "." + body + "." + sig,
		"unknown header member": seg(`{"alg":"ES256","zip":"DEF"}`) + "." + body + "." + sig,
		"duplicate header":      seg(`{"alg":"ES256","alg":"none"}`) + "." + body + "." + sig,
		"duplicate claim":       seg(`{"alg":"ES256"}`) + "." + seg(`{"sub":"alice","sub":"mallory"}`) + "." + sig,
		"two parts":             seg(`{"alg":"ES256"}`) + "." + body,
		"oversized":             seg(`{"alg":"ES256"}`) + "." + strings.Repeat("A", evidence.MaxIDTokenBytes) + "." + sig,
	} {
		if _, err := evidence.ParseIDToken(compact); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Keys go through evidence.ParseUpstreamKey: the RFC 7638 thumbprint, and the keys neither side uses (any private
// member, encryption, weak or huge RSA, duplicate members).
func TestKeysParseAsOfflineVerificationDoes(t *testing.T) {
	rfc := `{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}`
	k, err := parseKey([]byte(rfc))
	if err != nil {
		t.Fatal(err)
	}
	if k.Thumbprint() != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" || string(k.raw) != rfc || !k.Fits(evidence.JWSRS256) || k.Fits(evidence.JWSES256) {
		t.Fatalf("key %+v", k)
	}
	x := `"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"`
	for name, raw := range map[string]string{
		"private d":   `{"kty":"OKP","crv":"Ed25519",` + x + `,"d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}`,
		"private p":   `{"kty":"RSA","n":"` + seg(strings.Repeat("\xff", 256)) + `","e":"AQAB","p":"AQAB"}`,
		"encryption":  `{"kty":"OKP","crv":"Ed25519","use":"enc",` + x + `}`,
		"symmetric":   `{"kty":"oct","k":"c2VjcmV0"}`,
		"weak rsa":    `{"kty":"RSA","n":"` + seg(strings.Repeat("\xff", 128)) + `","e":"AQAB"}`,
		"huge rsa":    `{"kty":"RSA","n":"` + seg(strings.Repeat("\xff", 8192/8+1)) + `","e":"AQAB"}`,
		"other alg":   `{"kty":"OKP","crv":"Ed25519","alg":"HS256",` + x + `}`,
		"duplicate x": `{"kty":"OKP","crv":"Ed25519",` + x + `,` + x + `}`,
	} {
		if _, err := parseKey([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// pick: a kid names its key; without one, exactly one key must fit the algorithm.
func TestPick(t *testing.T) {
	ed := func(kid string) key {
		k, err := parseKey([]byte(`{"kty":"OKP","crv":"Ed25519","kid":"` + kid + `","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	keys := []key{ed("a"), ed("b")}
	if k, ok := pick(keys, "b", evidence.JWSEdDSA); !ok || k.Kid != "b" {
		t.Fatal("kid b")
	}
	if _, ok := pick(keys, "", evidence.JWSEdDSA); ok {
		t.Fatal("no kid, two keys fit")
	}
	if _, ok := pick(keys[:1], "", evidence.JWSES256); ok {
		t.Fatal("a key that doesn't fit the algorithm")
	}
	if _, ok := pick(keys[:1], "", evidence.JWSEdDSA); !ok {
		t.Fatal("no kid, one key fits")
	}
}
