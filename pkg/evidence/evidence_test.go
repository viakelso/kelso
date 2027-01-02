package evidence

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"viakelso.com/kelso/pkg/grant/dcbor"
)

const (
	rpID   = "kelso.example.org"
	origin = "https://kelso.example.org"
)

func h32(label string) []byte {
	h := sha256.Sum256([]byte("kelso-testvector\x00hash-" + label))
	return h[:]
}

func sampleStatement() Statement {
	return Statement{
		V: Version, Wsp: "ten_01", Aid: "apr_01", Nonce: bytes.Repeat([]byte{0x22}, 16),
		Iat: 1_760_000_000, Exp: 1_760_000_600, Brk: "brk_aaaa", Con: "con_github",
		Op: "github.issue.comment.create@1", Eff: []string{"outward"}, Root: "usr_01",
		Ch: h32("chain"), DH: h32("dh"), RH: h32("rh"),
		Bind: map[string]string{"owner": "o", "repo": "r", "number": "1"},
		BH:   map[string][]byte{"/body": h32("body")}, N: 1, Dec: DecisionApprove,
	}
}

// passkey is a test authenticator.
type passkey struct {
	alg  int
	priv crypto.Signer
	cose []byte
	cred []byte
}

func coseKey(t testing.TB, pub crypto.PublicKey, alg int) []byte {
	t.Helper()
	var m map[int]any
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		b, _ := k.Bytes()
		m = map[int]any{1: 2, 3: alg, -1: 1, -2: b[1:33], -3: b[33:]}
	case ed25519.PublicKey:
		m = map[int]any{1: 1, 3: alg, -1: 6, -2: []byte(k)}
	case *rsa.PublicKey:
		m = map[int]any{1: 3, 3: alg, -1: k.N.Bytes(), -2: big.NewInt(int64(k.E)).Bytes()}
	}
	b, err := dcbor.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newPasskey(t testing.TB, alg int) passkey {
	t.Helper()
	var priv crypto.Signer
	var err error
	switch alg {
	case AlgES256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case AlgEdDSA, AlgEd25519:
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	case AlgRS256:
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	return passkey{alg: alg, priv: priv, cose: coseKey(t, priv.Public(), alg), cred: []byte("cred-" + fmt.Sprint(alg))}
}

func (p passkey) key() Key {
	return Key{CredentialID: p.cred, COSEKey: p.cose, Alg: p.alg, RPID: rpID, Origin: origin}
}

type assertOpts struct {
	typ, origin, rpID string
	challenge         []byte
	flags             byte
	cdj               []byte
	ad                []byte
	crossOrigin       bool
}

func authData(rp string, flags byte, count uint32) []byte {
	h := sha256.Sum256([]byte(rp))
	ad := append(h[:], flags)
	return binary.BigEndian.AppendUint32(ad, count)
}

func (p passkey) sign(t testing.TB, msg []byte) []byte {
	t.Helper()
	var sig []byte
	var err error
	switch p.alg {
	case AlgES256:
		d := sha256.Sum256(msg)
		sig, err = ecdsa.SignASN1(rand.Reader, p.priv.(*ecdsa.PrivateKey), d[:])
	case AlgEdDSA, AlgEd25519:
		sig = ed25519.Sign(p.priv.(ed25519.PrivateKey), msg)
	case AlgRS256:
		d := sha256.Sum256(msg)
		sig, err = rsa.SignPKCS1v15(rand.Reader, p.priv.(*rsa.PrivateKey), crypto.SHA256, d[:])
	}
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// assert produces evidence over st as a browser and authenticator would, with overrides.
func (p passkey) assert(t testing.TB, st []byte, idx *uint, o assertOpts) Evidence {
	t.Helper()
	if o.typ == "" {
		o.typ = "webauthn.get"
	}
	if o.origin == "" {
		o.origin = origin
	}
	if o.rpID == "" {
		o.rpID = rpID
	}
	if o.challenge == nil {
		o.challenge = Challenge(st)
	}
	if o.flags == 0 {
		o.flags = FlagUP | FlagUV
	}
	cdj := o.cdj
	if cdj == nil {
		extra := ""
		if o.crossOrigin {
			extra = `,"crossOrigin":true`
		}
		cdj = []byte(`{"type":"` + o.typ + `","challenge":"` + base64.RawURLEncoding.EncodeToString(o.challenge) +
			`","origin":"` + o.origin + `"` + extra + `}`)
	}
	ad := o.ad
	if ad == nil {
		ad = authData(o.rpID, o.flags, 7)
	}
	cdh := sha256.Sum256(cdj)
	sig := p.sign(t, append(bytes.Clone(ad), cdh[:]...))
	return Evidence{ST: st, I: idx, Who: "usr_01", Cred: p.cred, WA: Assertion{AD: ad, CDJ: cdj, Sig: sig}}
}

func TestStatementEncodeChallenge(t *testing.T) {
	s := sampleStatement()
	st, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	ch, err := s.Challenge()
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(append([]byte("kelso-approval-v2"), st...))
	if !bytes.Equal(ch, want[:]) {
		t.Fatal("challenge is not SHA-256(tag || st)")
	}
	back, err := DecodeStatement(st)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := back.Encode()
	if !bytes.Equal(again, st) {
		t.Fatal("round trip changed the statement")
	}
	// Optional fields absent; required containers never null.
	s.RH, s.BH, s.Eff, s.Bind = nil, nil, nil, nil
	st2, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(st2, []byte{0x62, 'r', 'h'}) || bytes.Contains(st2, []byte{0x62, 'b', 'h'}) || bytes.Contains(st2, []byte{0xf6}) {
		t.Fatalf("optional fields or null present: % x", st2)
	}
}

func TestStatementValidate(t *testing.T) {
	for name, c := range map[string]struct {
		m  func(*Statement)
		ok bool
	}{
		"sample":          {func(*Statement) {}, true},
		"version 1":       {func(s *Statement) { s.V = 1 }, false},
		"no aid":          {func(s *Statement) { s.Aid = "" }, false},
		"nonce 15":        {func(s *Statement) { s.Nonce = s.Nonce[:15] }, false},
		"lifetime 601":    {func(s *Statement) { s.Exp = s.Iat + 601 }, false},
		"lifetime 600":    {func(s *Statement) { s.Exp = s.Iat + 600 }, true},
		"exp before iat":  {func(s *Statement) { s.Exp = s.Iat - 1 }, false},
		"short ch":        {func(s *Statement) { s.Ch = s.Ch[:31] }, false},
		"short rh":        {func(s *Statement) { s.RH = []byte{1} }, false},
		"n zero":          {func(s *Statement) { s.N = 0 }, false},
		"deny":            {func(s *Statement) { s.Dec = "deny" }, false},
		"answer":          {func(s *Statement) { s.Dec = DecisionAnswer }, true},
		"unknown effect":  {func(s *Statement) { s.Eff = []string{"loud"} }, false},
		"repeated effect": {func(s *Statement) { s.Eff = []string{"money", "money"} }, false},
		"short bh":        {func(s *Statement) { s.BH = map[string][]byte{"/a": {1}} }, false},
		"empty bh map":    {func(s *Statement) { s.BH = map[string][]byte{} }, false},
	} {
		s := sampleStatement()
		c.m(&s)
		if err := s.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	answer := sampleStatement()
	answer.Dec = DecisionAnswer
	if (Batch{V: Version, Items: []Statement{answer}}).Validate() == nil {
		t.Error("an answer to a service's question accepted in a batch")
	}
	answer.Bind = map[string]string{AnswerBind + "1": AnswerChoice(2), AnswerBind + "2": AnswerDecline, AnswerBind + "4": AnswerAccept}
	if got := answer.ServiceAnswers(); !slices.Equal(got, []string{"choice 2", "decline"}) {
		t.Error("the signed answers are", got)
	}
	answer.Dec = DecisionApprove
	if answer.ServiceAnswers() != nil {
		t.Error("an approval has service answers")
	}
	if (Batch{V: Version}).Validate() == nil {
		t.Error("empty batch accepted")
	}
	items := make([]Statement, MaxBatchItems+1)
	for i := range items {
		items[i] = sampleStatement()
	}
	if (Batch{V: Version, Items: items}).Validate() == nil {
		t.Error("oversized batch accepted")
	}
}

func TestVerifyAssertionAlgorithms(t *testing.T) {
	st, _ := sampleStatement().Encode()
	for _, alg := range []int{AlgES256, AlgEdDSA, AlgEd25519, AlgRS256} {
		p := newPasskey(t, alg)
		v, err := VerifyAssertion(p.assert(t, st, nil, assertOpts{}), p.key())
		if err != nil {
			t.Fatalf("alg %d: %v", alg, err)
		}
		if v.Statement.Aid != "apr_01" || v.SignCount != 7 || v.InBatch {
			t.Fatalf("alg %d: %+v", alg, v)
		}
	}
	// -8 and -19 are interchangeable for a registered Ed25519 key.
	p := newPasskey(t, AlgEdDSA)
	k := p.key()
	k.Alg = AlgEd25519
	if _, err := VerifyAssertion(p.assert(t, st, nil, assertOpts{}), k); err != nil {
		t.Fatalf("-8 key registered as -19: %v", err)
	}
	k.Alg = AlgES256
	if _, err := VerifyAssertion(p.assert(t, st, nil, assertOpts{}), k); !errors.Is(err, ErrAssertion) {
		t.Fatal("algorithm mismatch accepted")
	}
}

func TestVerifyAssertionRefusals(t *testing.T) {
	st, _ := sampleStatement().Encode()
	p := newPasskey(t, AlgES256)
	other := newPasskey(t, AlgES256)
	otherSt := func() []byte { s := sampleStatement(); s.N = 2; b, _ := s.Encode(); return b }()
	for name, ev := range map[string]Evidence{
		"type create":      p.assert(t, st, nil, assertOpts{typ: "webauthn.create"}),
		"wrong challenge":  p.assert(t, st, nil, assertOpts{challenge: Challenge(otherSt)}),
		"raw challenge":    p.assert(t, st, nil, assertOpts{challenge: st}),
		"wrong origin":     p.assert(t, st, nil, assertOpts{origin: "https://evil.example"}),
		"origin prefix":    p.assert(t, st, nil, assertOpts{origin: origin + ".evil.example"}),
		"cross origin":     p.assert(t, st, nil, assertOpts{crossOrigin: true}),
		"wrong rp":         p.assert(t, st, nil, assertOpts{rpID: "evil.example"}),
		"no UV":            p.assert(t, st, nil, assertOpts{flags: FlagUP}),
		"no UP":            p.assert(t, st, nil, assertOpts{flags: FlagUV}),
		"AT flag":          p.assert(t, st, nil, assertOpts{flags: FlagUP | FlagUV | FlagAT}),
		"other key signed": other.assert(t, st, nil, assertOpts{}),
		"dup challenge":    p.assert(t, st, nil, assertOpts{cdj: []byte(`{"type":"webauthn.get","challenge":"AAAA","challenge":"` + base64.RawURLEncoding.EncodeToString(Challenge(st)) + `","origin":"` + origin + `"}`)}),
		"padded challenge": p.assert(t, st, nil, assertOpts{cdj: []byte(`{"type":"webauthn.get","challenge":"` + base64.URLEncoding.EncodeToString(Challenge(st)) + `","origin":"` + origin + `"}`)}),
		"cdj not json":     p.assert(t, st, nil, assertOpts{cdj: []byte(`type=webauthn.get`)}),
		"trailing ad":      p.assert(t, st, nil, assertOpts{ad: append(authData(rpID, FlagUP|FlagUV, 1), 0)}),
		"short ad":         p.assert(t, st, nil, assertOpts{ad: authData(rpID, FlagUP|FlagUV, 1)[:36]}),
		"index on single":  p.assert(t, st, ptr(0), assertOpts{}),
		"st not canonical": p.assert(t, append(bytes.Clone(st), 0), nil, assertOpts{}),
	} {
		if _, err := VerifyAssertion(ev, p.key()); !errors.Is(err, ErrAssertion) {
			t.Errorf("%s: %v", name, err)
		}
	}
	ev := p.assert(t, st, nil, assertOpts{})
	for name, mod := range map[string]func(*Evidence, *Key){
		"cred id":        func(e *Evidence, _ *Key) { e.Cred = []byte("other") },
		"sig flipped":    func(e *Evidence, _ *Key) { e.WA.Sig = flip(e.WA.Sig) },
		"ad flipped":     func(e *Evidence, _ *Key) { e.WA.AD = flip(e.WA.AD) },
		"cdj flipped":    func(e *Evidence, _ *Key) { e.WA.CDJ = append(bytes.Clone(e.WA.CDJ), ' ') },
		"st swapped":     func(e *Evidence, _ *Key) { e.ST = otherSt },
		"key origin":     func(_ *Evidence, k *Key) { k.Origin = "https://other.example" },
		"key rp":         func(_ *Evidence, k *Key) { k.RPID = "other.example" },
		"key empty cred": func(_ *Evidence, k *Key) { k.CredentialID = nil },
		"key bad cose":   func(_ *Evidence, k *Key) { k.COSEKey = []byte{0xa0} },
	} {
		e, k := ev, p.key()
		e.WA = Assertion{AD: bytes.Clone(ev.WA.AD), CDJ: bytes.Clone(ev.WA.CDJ), Sig: bytes.Clone(ev.WA.Sig)}
		mod(&e, &k)
		if _, err := VerifyAssertion(e, k); !errors.Is(err, ErrAssertion) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func ptr(i uint) *uint { return &i }

func flip(b []byte) []byte { c := bytes.Clone(b); c[len(c)/2] ^= 1; return c }

func TestVerifyBatch(t *testing.T) {
	a, b := sampleStatement(), sampleStatement()
	b.Aid, b.Nonce = "apr_02", bytes.Repeat([]byte{0x33}, 16)
	st, err := Batch{V: Version, Items: []Statement{a, b}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	p := newPasskey(t, AlgEd25519)
	v, err := VerifyAssertion(p.assert(t, st, ptr(1), assertOpts{}), p.key())
	if err != nil || !v.InBatch || v.Index != 1 || v.Statement.Aid != "apr_02" || len(v.Batch.Items) != 2 {
		t.Fatalf("batch item 1: %+v %v", v, err)
	}
	if _, err := VerifyAssertion(p.assert(t, st, ptr(2), assertOpts{}), p.key()); !errors.Is(err, ErrAssertion) {
		t.Error("index out of range accepted")
	}
	if _, err := VerifyAssertion(p.assert(t, st, nil, assertOpts{}), p.key()); !errors.Is(err, ErrAssertion) {
		t.Error("batch without index accepted")
	}
}

func TestExtensionsInAuthData(t *testing.T) {
	st, _ := sampleStatement().Encode()
	p := newPasskey(t, AlgES256)
	ext, _ := dcbor.Marshal(map[string]any{"credProps": map[string]bool{"rk": true}})
	ad := append(authData(rpID, FlagUP|FlagUV|FlagED, 3), ext...)
	if _, err := VerifyAssertion(p.assert(t, st, nil, assertOpts{ad: ad}), p.key()); err != nil {
		t.Fatalf("extensions refused: %v", err)
	}
	bad := append(authData(rpID, FlagUP|FlagUV|FlagED, 3), 0xa1)
	if _, err := VerifyAssertion(p.assert(t, st, nil, assertOpts{ad: bad}), p.key()); !errors.Is(err, ErrAssertion) {
		t.Fatal("truncated extensions accepted")
	}
}

func TestParsePublicKey(t *testing.T) {
	ec := newPasskey(t, AlgES256)
	if _, alg, err := ParsePublicKey(ec.cose); err != nil || alg != AlgES256 {
		t.Fatalf("ES256: %v", err)
	}
	notOnCurve, _ := dcbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: bytes.Repeat([]byte{1}, 32), -3: bytes.Repeat([]byte{2}, 32)})
	small, _ := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // the parser must refuse it
	for name, k := range map[string][]byte{
		"not on curve": notOnCurve,
		"P-384 crv":    mustCOSE(t, map[int]any{1: 2, 3: -7, -1: 2, -2: make([]byte, 32), -3: make([]byte, 32)}),
		"ed448":        mustCOSE(t, map[int]any{1: 1, 3: -8, -1: 7, -2: make([]byte, 57)}),
		"kty/alg mix":  mustCOSE(t, map[int]any{1: 1, 3: -7, -1: 6, -2: make([]byte, 32)}),
		"no alg":       mustCOSE(t, map[int]any{1: 1, -1: 6, -2: make([]byte, 32)}),
		"rsa 1024":     coseKey(t, &small.PublicKey, AlgRS256),
		"rsa e even":   mustCOSE(t, map[int]any{1: 3, 3: -257, -1: append([]byte{0x80}, make([]byte, 255)...), -2: []byte{2}}),
		"ps256":        mustCOSE(t, map[int]any{1: 3, 3: -37, -1: append([]byte{0x80}, make([]byte, 255)...), -2: []byte{1, 0, 1}}),
		"dup label":    {0xa2, 0x01, 0x01, 0x01, 0x02},
		"not a map":    {0x80},
		"empty":        {},
		"tagged":       {0xc0, 0xa0},
	} {
		if _, _, err := ParsePublicKey(k); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func mustCOSE(t *testing.T, m map[int]any) []byte {
	t.Helper()
	b, err := cbor.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEvidenceEncodeDecode(t *testing.T) {
	st, _ := sampleStatement().Encode()
	p := newPasskey(t, AlgEd25519)
	ev := p.assert(t, st, nil, assertOpts{})
	b, err := ev.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeEvidence(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAssertion(back, p.key()); err != nil {
		t.Fatalf("decoded evidence: %v", err)
	}
	if _, err := DecodeEvidence(append(b, 0)); err == nil {
		t.Error("trailing byte accepted")
	}
	if _, err := (Evidence{}).Encode(); err == nil {
		t.Error("empty evidence encoded")
	}
}

func TestErrorsDoNotQuote(t *testing.T) {
	s := sampleStatement()
	s.Aid = "KELSOCANARY_aid"
	st, _ := s.Encode()
	p := newPasskey(t, AlgEd25519)
	ev := p.assert(t, st, nil, assertOpts{origin: "https://KELSOCANARY.example"})
	_, err := VerifyAssertion(ev, p.key())
	if err == nil || strings.Contains(err.Error(), "KELSOCANARY") {
		t.Fatalf("err = %v", err)
	}
}

// Regression: client data is read by exact member names; case variants of known names are refused.
func TestClientDataExactNames(t *testing.T) {
	st, _ := sampleStatement().Encode()
	p := newPasskey(t, AlgEd25519)
	ch := base64.RawURLEncoding.EncodeToString(Challenge(st))
	for name, cdj := range map[string]string{
		"TYPE variant":        `{"type":"webauthn.create","TYPE":"webauthn.get","challenge":"` + ch + `","origin":"` + origin + `"}`,
		"crossorigin variant": `{"type":"webauthn.get","challenge":"` + ch + `","origin":"` + origin + `","crossOrigin":true,"crossorigin":false}`,
		"only upper-case":     `{"Type":"webauthn.get","challenge":"` + ch + `","origin":"` + origin + `"}`,
		"type not a string":   `{"type":["webauthn.get"],"challenge":"` + ch + `","origin":"` + origin + `"}`,
		"crossOrigin string":  `{"type":"webauthn.get","challenge":"` + ch + `","origin":"` + origin + `","crossOrigin":"false"}`,
		"array":               `["webauthn.get"]`,
	} {
		if _, err := VerifyAssertion(p.assert(t, st, nil, assertOpts{cdj: []byte(cdj)}), p.key()); !errors.Is(err, ErrAssertion) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Extra unknown members (tokenBinding, topOrigin, …) and crossOrigin:false are fine.
	ok := `{"type":"webauthn.get","challenge":"` + ch + `","origin":"` + origin + `","crossOrigin":false,"other_keys_can_be_added_here":"x"}`
	v, err := VerifyAssertion(p.assert(t, st, nil, assertOpts{cdj: []byte(ok)}), p.key())
	if err != nil {
		t.Fatalf("valid client data refused: %v", err)
	}
	// The decider is returned for the approval service to bind to the credential.
	if v.Who != "usr_01" {
		t.Fatalf("Who = %q", v.Who)
	}
}

// Regression: decoders return the zero value with an error.
func TestDecodeZeroOnError(t *testing.T) {
	s := sampleStatement()
	s.N = 0 // encodes, but doesn't validate
	b, err := dcbor.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeStatement(b)
	if err == nil || got.Aid != "" {
		t.Fatalf("DecodeStatement returned %+v, %v", got, err)
	}
	bb, _ := dcbor.Marshal(Batch{V: Version, Items: []Statement{s}})
	gb, err := DecodeBatch(bb)
	if err == nil || len(gb.Items) != 0 {
		t.Fatalf("DecodeBatch returned %+v, %v", gb, err)
	}
}
