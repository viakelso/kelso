package dpop

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

// pubOnly is a signer that only exposes a public key (for the thumbprint vector).
type pubOnly struct{ pub *ecdsa.PublicKey }

func (p pubOnly) Public() crypto.PublicKey                                { return p.pub }
func (pubOnly) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) { return nil, nil }

func TestThumbprintRFC9449Vector(t *testing.T) {
	// The example key of RFC 9449 section 4.1 and its jkt from section 6.1 (also in 05 Access tokens).
	x, _ := base64.RawURLEncoding.DecodeString("l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs")
	y, _ := base64.RawURLEncoding.DecodeString("9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA")
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		t.Fatal(err)
	}
	k, err := FromSigner(pubOnly{pub})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := k.Thumbprint(), "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"; got != want {
		t.Fatalf("thumbprint = %s, want %s", got, want)
	}
}

func TestProofVerifies(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("HTTPS://Kelso.Example.org:443/v1/approvals?status=pending#x")
	now := time.Unix(1_765_000_000, 0)
	p, err := k.Proof("post", u, "at-value", "n-1", now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(p, ".")
	if len(parts) != 3 {
		t.Fatalf("proof has %d parts", len(parts))
	}
	var h struct {
		Typ, Alg string
		JWK      JWK
	}
	mustJSON(t, parts[0], &h)
	if h.Typ != Typ || h.Alg != Alg || h.JWK != k.PublicJWK() {
		t.Fatalf("header = %+v", h)
	}
	var c Claims
	mustJSON(t, parts[1], &c)
	want := Claims{JTI: c.JTI, HTM: "POST", HTU: "https://kelso.example.org/v1/approvals", IAT: now.Unix(), ATH: ATH("at-value"), Nonce: "n-1"}
	if c != want || len(c.JTI) < 22 {
		t.Fatalf("claims = %+v, want %+v", c, want)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if len(sig) != 64 {
		t.Fatalf("signature is %d bytes", len(sig))
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(k.pub, digest[:], r, s) {
		t.Fatal("signature does not verify")
	}
	p2, _ := k.Proof("POST", u, "at-value", "n-1", now)
	var c2 Claims
	mustJSON(t, strings.Split(p2, ".")[1], &c2)
	if c2.JTI == c.JTI {
		t.Fatal("jti repeated")
	}
}

func TestNoAthWithoutToken(t *testing.T) {
	k, _ := Generate()
	u, _ := url.Parse("https://g.example/oauth2/token")
	p, _ := k.Proof("POST", u, "", "", time.Now())
	var c map[string]any
	mustJSON(t, strings.Split(p, ".")[1], &c)
	if _, ok := c["ath"]; ok {
		t.Fatal("ath present at the token endpoint")
	}
	if _, ok := c["nonce"]; ok {
		t.Fatal("empty nonce encoded")
	}
}

func TestHTU(t *testing.T) {
	for in, want := range map[string]string{
		"https://g.example/v1/x?y=1":     "https://g.example/v1/x",
		"HTTPS://G.EXAMPLE:443/v1/x":     "https://g.example/v1/x",
		"http://127.0.0.1:80/mcp":        "http://127.0.0.1/mcp",
		"http://127.0.0.1:8080/mcp#frag": "http://127.0.0.1:8080/mcp",
		"https://g.example":              "https://g.example/",
		"https://g.example/v1/a%2Fb":     "https://g.example/v1/a%2Fb",
		"https://[::1]:443/v1":           "https://[::1]/v1",
		"https://[::1]:8443/v1":          "https://[::1]:8443/v1",
	} {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := HTU(u); got != want {
			t.Errorf("HTU(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestPKCS8RoundTrip(t *testing.T) {
	k, _ := Generate()
	der, err := k.MarshalPKCS8()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ParsePKCS8(der)
	if err != nil {
		t.Fatal(err)
	}
	if k2.Thumbprint() != k.Thumbprint() {
		t.Fatal("thumbprint changed")
	}
	if _, err := ParsePKCS8([]byte("garbage")); err == nil || strings.Contains(err.Error(), "garbage") {
		t.Fatalf("err = %v", err)
	}
}

func mustJSON(t *testing.T, seg string, v any) {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func TestSignJWT(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.SignJWT("", map[string]any{}); err == nil {
		t.Fatal("a JWT without typ was signed")
	}
	tok, err := k.SignJWT("kelso-actor+jwt", map[string]any{"sub": "agt_x"})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	var h map[string]any
	mustJSON(t, parts[0], &h)
	if h["typ"] != "kelso-actor+jwt" || h["alg"] != Alg || h["jwk"] == nil || h["kid"] != nil || len(h) != 3 {
		t.Fatalf("header = %v", h)
	}
	var c map[string]any
	mustJSON(t, parts[1], &c)
	if c["sub"] != "agt_x" {
		t.Fatalf("claims = %v", c)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(k.pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("signature does not verify")
	}
}
