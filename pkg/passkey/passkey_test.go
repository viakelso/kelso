package passkey_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/passkey"
	"viakelso.com/kelso/pkg/passkey/passkeytest"
)

const (
	rpID   = "kelso.example"
	origin = "https://kelso.example"
)

func TestVerify(t *testing.T) {
	for _, alg := range []int{passkey.AlgES256, passkey.AlgEdDSA} {
		a := passkeytest.New(t, alg, rpID, origin)
		challenge := sha256.Sum256([]byte("what the person confirms"))
		as := a.Assert(challenge[:])
		ad, err := passkey.Verify(as, challenge[:], a.Key())
		if err != nil {
			t.Fatalf("alg %d: %v", alg, err)
		}
		if ad.Flags&(passkey.FlagUP|passkey.FlagUV) != passkey.FlagUP|passkey.FlagUV || ad.SignCount != 1 {
			t.Fatalf("alg %d: authenticator data %+v", alg, ad)
		}
	}
}

func TestVerifyRefusals(t *testing.T) {
	a := passkeytest.New(t, passkey.AlgES256, rpID, origin)
	other := passkeytest.New(t, passkey.AlgEdDSA, rpID, origin)
	challenge := sha256.Sum256([]byte("statement"))
	good := a.Assert(challenge[:])
	flip := func(b []byte, i int) []byte {
		c := append([]byte(nil), b...)
		c[i] ^= 1
		return c
	}
	cdj := func(typ, ch, org string, extra string) []byte {
		return []byte(`{"type":"` + typ + `","challenge":"` + ch + `","origin":"` + org + `"` + extra + `}`)
	}
	b64 := base64.RawURLEncoding.EncodeToString(challenge[:])
	cases := map[string]struct {
		as  passkey.Assertion
		ch  []byte
		key passkey.Key
	}{
		"other challenge":        {good, flip(challenge[:], 0), a.Key()},
		"other credential":       {good, challenge[:], other.Key()},
		"wrong credential id":    {func() passkey.Assertion { x := good; x.Cred = flip(x.Cred, 0); return x }(), challenge[:], a.Key()},
		"signature altered":      {func() passkey.Assertion { x := good; x.Sig = flip(x.Sig, 10); return x }(), challenge[:], a.Key()},
		"auth data altered":      {func() passkey.Assertion { x := good; x.AD = flip(x.AD, 36); return x }(), challenge[:], a.Key()},
		"other origin":           {good, challenge[:], func() passkey.Key { k := a.Key(); k.Origin = "https://evil.example"; return k }()},
		"other rp id":            {good, challenge[:], func() passkey.Key { k := a.Key(); k.RPID = "evil.example"; return k }()},
		"registered alg differs": {good, challenge[:], func() passkey.Key { k := a.Key(); k.Alg = passkey.AlgRS256; return k }()},
		"no user verification":   {a.AssertFlags(challenge[:], passkey.FlagUP, cdj("webauthn.get", b64, origin, "")), challenge[:], a.Key()},
		"no user presence":       {a.AssertFlags(challenge[:], passkey.FlagUV, cdj("webauthn.get", b64, origin, "")), challenge[:], a.Key()},
		"create type":            {a.AssertFlags(challenge[:], passkey.FlagUP|passkey.FlagUV, cdj("webauthn.create", b64, origin, "")), challenge[:], a.Key()},
		"cross origin":           {a.AssertFlags(challenge[:], passkey.FlagUP|passkey.FlagUV, cdj("webauthn.get", b64, origin, `,"crossOrigin":true`)), challenge[:], a.Key()},
		"case-folded member":     {a.AssertFlags(challenge[:], passkey.FlagUP|passkey.FlagUV, cdj("webauthn.get", b64, origin, `,"Origin":"x"`)), challenge[:], a.Key()},
		"empty challenge":        {good, nil, a.Key()},
		"huge signature":         {func() passkey.Assertion { x := good; x.Sig = make([]byte, 2048); return x }(), challenge[:], a.Key()},
	}
	for name, c := range cases {
		if _, err := passkey.Verify(c.as, c.ch, c.key); !errors.Is(err, passkey.ErrAssertion) {
			t.Errorf("%s: err = %v, want ErrAssertion", name, err)
		} else if strings.Contains(err.Error(), b64) {
			t.Errorf("%s: the error quotes the input", name)
		}
	}
}

func TestParseAuthenticatorData(t *testing.T) {
	rp := sha256.Sum256([]byte(rpID))
	base := binary.BigEndian.AppendUint32(append(rp[:], passkey.FlagUP|passkey.FlagUV), 7)
	if _, err := passkey.ParseAuthenticatorData(base); err != nil {
		t.Fatal(err)
	}
	if _, err := passkey.ParseAuthenticatorData(append(append([]byte(nil), base...), 0)); err == nil {
		t.Error("trailing bytes accepted")
	}
	at := append([]byte(nil), base...)
	at[32] |= passkey.FlagAT
	if _, err := passkey.ParseAuthenticatorData(at); err == nil {
		t.Error("attested credential data accepted")
	}
	ext, _ := dcbor.Marshal(map[string]any{"credProtect": 1})
	ed := append([]byte(nil), base...)
	ed[32] |= passkey.FlagED
	if _, err := passkey.ParseAuthenticatorData(append(ed, ext...)); err != nil {
		t.Errorf("extensions refused: %v", err)
	}
	if _, err := passkey.ParseAuthenticatorData(base[:36]); err == nil {
		t.Error("short data accepted")
	}
}

func TestParsePublicKey(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pt, _ := ec.PublicKey.Bytes()
	good, _ := dcbor.Marshal(map[int]any{1: 2, 3: passkey.AlgES256, -1: 1, -2: pt[1:33], -3: pt[33:]})
	if _, alg, err := passkey.ParsePublicKey(good); err != nil || alg != passkey.AlgES256 {
		t.Fatalf("ES256: alg %d, %v", alg, err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	for name, m := range map[string]map[int]any{
		"EC2 with EdDSA": {1: 2, 3: passkey.AlgEdDSA, -1: 1, -2: pt[1:33], -3: pt[33:]},
		"OKP on X25519":  {1: 1, 3: passkey.AlgEdDSA, -1: 4, -2: []byte(pub)},
		"short x":        {1: 1, 3: passkey.AlgEdDSA, -1: 6, -2: []byte(pub)[:31]},
		"no alg":         {1: 1, -1: 6, -2: []byte(pub)},
		"small RSA":      {1: 3, 3: passkey.AlgRS256, -1: make([]byte, 128), -2: []byte{1, 0, 1}},
		"unknown kty":    {1: 4, 3: passkey.AlgES256},
	} {
		b, _ := dcbor.Marshal(m)
		if _, _, err := passkey.ParsePublicKey(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
