package grant

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
)

var ctx = context.Background()

func TestSignVerifyRoundTrip(t *testing.T) {
	s := signerFor("a")
	b, err := Sign(ctx, s, sampleGrant())
	if err != nil {
		t.Fatal(err)
	}
	g, err := Verify(b, keysetFor(1, s))
	if err != nil {
		t.Fatal(err)
	}
	want := sampleGrant()
	again, _ := Encode(want)
	got, _ := Encode(g)
	if !bytes.Equal(again, got) {
		t.Fatal("grant changed in the round trip")
	}
	m, _ := cose.Parse(b, ContentType)
	if m.Header.Alg != AlgEd25519 || m.Header.Kid != "gk_a" {
		t.Fatalf("header %+v: gateways emit -19 with the kid", m.Header)
	}
}

func TestSignSetsOrChecksKid(t *testing.T) {
	g := sampleGrant()
	g.Kid = ""
	b, err := Sign(ctx, signerFor("a"), g)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := Verify(b, keysetFor(1, signerFor("a"))); err != nil || v.Kid != "gk_a" {
		t.Fatalf("kid not set: %v", err)
	}
	g.Kid = "gk_other"
	if _, err := Sign(ctx, signerFor("a"), g); err == nil {
		t.Fatal("mismatched kid accepted")
	}
}

func TestVerifyRefusals(t *testing.T) {
	a, b := signerFor("a"), signerFor("b")
	good, _ := Sign(ctx, a, sampleGrant())
	ks := keysetFor(1, a)

	check := func(name string, in []byte, ks Keyset, code string) {
		t.Helper()
		_, err := Verify(in, ks)
		if RefusalCode(err) != code {
			t.Errorf("%s: code %q (%v), want %q", name, RefusalCode(err), err, code)
		}
	}
	check("unknown kid", good, keysetFor(1, b), RefusalUnknownKid)
	// Same kid, different key: the signature fails.
	impostor := keysetFor(1, b)
	impostor.Keys[0].Kid = "gk_a"
	check("wrong key", good, impostor, RefusalGrantInvalid)
	check("garbage", []byte("not a grant"), ks, RefusalGrantInvalid)
	check("empty", nil, ks, RefusalGrantInvalid)
	tampered := bytes.Clone(good)
	tampered[len(tampered)-70] ^= 1 // inside the payload
	check("tampered payload", tampered, ks, RefusalGrantInvalid)

	// A keyset (signed by the same key) is never read as a grant.
	ksb, _ := SignKeyset(ctx, a, ks)
	check("keyset as grant", ksb, ks, RefusalGrantInvalid)

	// A validly signed payload that isn't a valid grant.
	bad := sampleGrant()
	bad.Gid = []byte{1}
	payload, _ := dcbor.Marshal(bad)
	msg, _ := cose.Sign(ctx, a, ContentType, payload)
	check("signed invalid grant", msg, ks, RefusalGrantInvalid)

	// Payload kid differs from the header kid.
	other := sampleGrant()
	other.Kid = "gk_b"
	payload, _ = dcbor.Marshal(other)
	msg, _ = cose.Sign(ctx, a, ContentType, payload)
	check("kid mismatch", msg, ks, RefusalGrantInvalid)

	// Key validity: not yet valid or expired at iat.
	early := keysetFor(1, a)
	early.Keys[0].Nbf = sampleGrant().Iat + 1
	check("key not yet valid", good, early, RefusalGrantInvalid)
	late := keysetFor(1, a)
	late.Keys[0].Exp = u64(sampleGrant().Iat)
	check("key expired", good, late, RefusalGrantInvalid)

	// Oversized.
	check("oversized", make([]byte, MaxGrantBytes+1), ks, RefusalGrantInvalid)
}

// signLegacy signs like an older gateway: alg -8.
func signLegacy(t *testing.T, s cose.Ed25519Signer, payload []byte) []byte {
	t.Helper()
	prot, _ := dcbor.Marshal(map[int]any{1: AlgEdDSA, 3: ContentType, 4: []byte(s.Kid)})
	tbs, _ := dcbor.Marshal([]any{"Signature1", prot, []byte{}, payload})
	body, _ := dcbor.Marshal([]any{prot, map[int]any{}, payload, ed25519.Sign(s.Priv, tbs)})
	return dcbor.Tag(18, body)
}

func TestVerifyAcceptsLegacyEdDSA(t *testing.T) {
	a := signerFor("a")
	payload, _ := Encode(sampleGrant())
	if _, err := Verify(signLegacy(t, a, payload), keysetFor(1, a)); err != nil {
		t.Fatalf("alg -8 refused: %v", err)
	}
}

func TestVerifyRejectsNonCanonicalPayload(t *testing.T) {
	a := signerFor("a")
	payload, _ := Encode(sampleGrant())
	// Re-encode the same map with keys in reverse order: same meaning, not deterministic.
	var m map[string]cbor.RawMessage
	if err := cbor.Unmarshal(payload, &m); err != nil {
		t.Fatal(err)
	}
	em, _ := cbor.EncOptions{Sort: cbor.SortNone}.EncMode()
	var alt []byte
	for i := 0; i < 20; i++ { // map iteration order is random; find an order that differs
		alt, _ = em.Marshal(m)
		if !bytes.Equal(alt, payload) {
			break
		}
	}
	if bytes.Equal(alt, payload) {
		t.Skip("could not produce a different key order")
	}
	msg, _ := cose.Sign(ctx, a, ContentType, alt)
	if _, err := Verify(msg, keysetFor(1, a)); RefusalCode(err) != RefusalGrantInvalid {
		t.Fatalf("non-canonical payload accepted: %v", err)
	}
}

func TestErrorsDoNotLeakContent(t *testing.T) {
	g := sampleGrant()
	g.Call = "KELSOCANARY_call"
	g.Gid = []byte{1}
	_, err := Encode(g)
	if err == nil || strings.Contains(err.Error(), "KELSOCANARY") {
		t.Fatalf("err = %v", err)
	}
	var ge *Error
	if !errors.As(err, &ge) || !errors.Is(err, &Error{Code: RefusalGrantInvalid}) {
		t.Fatalf("not a typed refusal: %v", err)
	}
}

func TestValidate(t *testing.T) {
	type mod func(g *Grant)
	cases := map[string]struct {
		m  mod
		ok bool
	}{
		"sample":          {func(*Grant) {}, true},
		"version":         {func(g *Grant) { g.V = 2 }, false},
		"no kid":          {func(g *Grant) { g.Kid = "" }, false},
		"no aud":          {func(g *Grant) { g.Aud = "" }, false},
		"gid 15":          {func(g *Grant) { g.Gid = g.Gid[:15] }, false},
		"lifetime 61":     {func(g *Grant) { g.Exp = g.Iat + 61 }, false},
		"lifetime 60":     {func(g *Grant) { g.Exp = g.Iat + 60 }, true},
		"exp before iat":  {func(g *Grant) { g.Exp = g.Iat - 1 }, false},
		"empty appr":      {func(g *Grant) { g.Appr = []cbor.RawMessage{} }, false},
		"appr present":    {func(g *Grant) { g.Appr = []cbor.RawMessage{{0xa0}} }, true},
		"http without rh": {func(g *Grant) { g.Act.RH = nil }, false},
		"http short dh":   {func(g *Grant) { g.Act.DH = g.Act.DH[:31] }, false},
		"http no dh":      {func(g *Grant) { g.Act.DH = nil }, true},
		"http with tool":  {func(g *Grant) { g.Act.Tool = "x" }, false},
		"http no slot":    {func(g *Grant) { g.Act.Slot = "" }, false},
		"unknown kind":    {func(g *Grant) { g.Act.K = "smtp" }, false},
		"mcp": {func(g *Grant) {
			g.Act = Action{K: ActionMCP, Srv: "s", Tool: "t", TDH: h32("t"), AH: h32("a"), Egress: "read"}
		}, true},
		"mcp for an op": {func(g *Grant) {
			g.Act = Action{K: ActionMCP, Op: "x.file.search@1", DH: h32("d"), Srv: "s", Tool: "t", AH: h32("a"), Egress: "read"}
		}, true},
		"mcp for an op and pinned": {func(g *Grant) {
			g.Act = Action{K: ActionMCP, Op: "x.file.search@1", Srv: "s", Tool: "t", TDH: h32("t"), AH: h32("a"), Egress: "read"}
		}, false},
		"mcp neither for an op nor pinned": {func(g *Grant) {
			g.Act = Action{K: ActionMCP, Srv: "s", Tool: "t", AH: h32("a"), Egress: "read"}
		}, false},
		"mcp bad egress": {func(g *Grant) {
			g.Act = Action{K: ActionMCP, Srv: "s", Tool: "t", TDH: h32("t"), AH: h32("a"), Egress: "all"}
		}, false},
		"credential put": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "put", Slot: "default", Change: "chg_1"}
		}, true},
		"credential put without change": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "put", Slot: "default"}
		}, false},
		"credential check with change": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "check", Change: "chg_1"}
		}, false},
		"credential oauth.complete": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "oauth.complete", Slot: "oauth", SH: h32("state")}
		}, true},
		"credential oauth.complete without sh": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "oauth.complete", Slot: "oauth"}
		}, false},
		"credential oauth.begin without slot": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "oauth.begin"}
		}, false},
		"sign-in of an app": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "oauth.begin", Slot: "default", Consumer: "app_01"}
		}, true},
		"sign-in of nobody that exists": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "oauth.begin", Slot: "default", Consumer: "workspace"}
		}, false},
		"sign-in of an app without an id": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "oauth.begin", Slot: "default", Consumer: "app_"}
		}, false},
		"a check for somebody": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "check", Consumer: ConsumerKelso}
		}, true},
		"a call for an app":             {func(g *Grant) { g.Act.Consumer = "app_01" }, true},
		"a call for nobody that exists": {func(g *Grant) { g.Act.Consumer = "planner" }, false},
		"a use without an agent":        {func(g *Grant) { g.Act.Use = UseWithoutAgent }, true},
		"a use nobody knows":            {func(g *Grant) { g.Act.Use = "Agent" }, false},
		"credential destroy": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "destroy", Slot: "default", Gen: 7}
		}, true},
		"credential destroy without a generation": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "destroy", Slot: "default"}
		}, false},
		"credential destroy without slot": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "destroy", Gen: 7}
		}, false},
		"credential check with a generation": {func(g *Grant) {
			g.Act = Action{K: ActionCredential, Op: "check", Gen: 7}
		}, false},
		"stream with a generation": {func(g *Grant) {
			g.Act = Action{K: ActionStream, Op: "start", Kind: "socket", Gen: 7}
		}, false},
		"credential delete":     {func(g *Grant) { g.Act = Action{K: ActionCredential, Op: "delete"} }, true},
		"credential unknown op": {func(g *Grant) { g.Act = Action{K: ActionCredential, Op: "export"} }, false},
		"stream":                {func(g *Grant) { g.Act = Action{K: ActionStream, Op: "start", Kind: "gmail.watch"} }, true},
		"stream no kind":        {func(g *Grant) { g.Act = Action{K: ActionStream, Op: "start"} }, false},
		"class kind":            {func(g *Grant) { g.Cls.Kind = "admin" }, false},
		"unknown effect":        {func(g *Grant) { g.Cls.Eff = []Effect{"loud"} }, false},
		"repeated effect":       {func(g *Grant) { g.Cls.Eff = []Effect{EffectMoney, EffectMoney} }, false},
		"no effects":            {func(g *Grant) { g.Cls.Eff = nil }, true},
		"chain hash":            {func(g *Grant) { g.Chain.H = nil }, false},
		"decision out":          {func(g *Grant) { g.Dec.Out = "deny" }, false},
		"pv size":               {func(g *Grant) { g.Dec.PV = []byte{1} }, false},
		"tmo max":               {func(g *Grant) { g.Lim.Tmo = u64(MaxTimeoutMillis) }, true},
		"tmo over":              {func(g *Grant) { g.Lim.Tmo = u64(MaxTimeoutMillis + 1) }, false},
		"far future":            {func(g *Grant) { g.Iat, g.Exp = 1<<62, 1<<62+1 }, false},
	}
	for name, c := range cases {
		g := sampleGrant()
		c.m(&g)
		err := Validate(g)
		if (err == nil) != c.ok {
			t.Errorf("%s: Validate = %v, want ok=%v", name, err, c.ok)
		}
	}
}

func TestCheckClaims(t *testing.T) {
	g := sampleGrant() // iat 1_760_000_100, exp 1_760_000_160
	at := func(s int64) time.Time { return time.Unix(s, 0) }
	boot := at(1_760_000_000)
	for name, c := range map[string]struct {
		e    Expect
		code string
	}{
		"ok":              {Expect{"brk_aaaa", "ten_01", at(1_760_000_120), boot}, ""},
		"wrong broker":    {Expect{"brk_bbbb", "ten_01", at(1_760_000_120), boot}, RefusalWrongAudience},
		"wrong workspace": {Expect{"brk_aaaa", "wsp_02", at(1_760_000_120), boot}, RefusalWrongAudience},
		"skew ok future":  {Expect{"brk_aaaa", "ten_01", at(1_760_000_070), boot}, ""},
		"too early":       {Expect{"brk_aaaa", "ten_01", at(1_760_000_069), boot}, RefusalGrantExpired},
		"skew ok expired": {Expect{"brk_aaaa", "ten_01", at(1_760_000_190), boot}, ""},
		"expired":         {Expect{"brk_aaaa", "ten_01", at(1_760_000_191), boot}, RefusalGrantExpired},
		"before boot":     {Expect{"brk_aaaa", "ten_01", at(1_760_000_120), at(1_760_000_101)}, RefusalGrantExpired},
		"boot at iat":     {Expect{"brk_aaaa", "ten_01", at(1_760_000_120), at(1_760_000_100)}, ""},
		"zero boot":       {Expect{"brk_aaaa", "ten_01", at(1_760_000_120), time.Time{}}, RefusalGrantInvalid},
		"zero now":        {Expect{"brk_aaaa", "ten_01", time.Time{}, boot}, RefusalGrantInvalid},
		"no audience":     {Expect{"", "ten_01", at(1_760_000_120), boot}, RefusalGrantInvalid},
		"no workspace":    {Expect{"brk_aaaa", "", at(1_760_000_120), boot}, RefusalGrantInvalid},
	} {
		err := CheckClaims(g, c.e)
		if RefusalCode(err) != c.code {
			t.Errorf("%s: %q (%v), want %q", name, RefusalCode(err), err, c.code)
		}
	}
}

// ksNow is a current time for keyset checks: after keysetFor's iat.
var ksNow = time.Unix(1_760_000_500, 0)

// Regression: a keyset is accepted only from a pinned key that was valid at the keyset's iat, with an iat not
// before the pinned keyset's and not in the future.
func TestVerifyKeysetSignerValidityAndIat(t *testing.T) {
	a, b, evil := signerFor("a"), signerFor("b"), signerFor("evil")
	pinned := keysetFor(1, a, b)            // iat 1_760_000_000, keys nbf 1_750_000_000
	pinned.Keys[0].Exp = u64(1_760_000_200) // a is retired at 1_760_000_200
	next := func(iat uint64) Keyset {
		ks := keysetFor(2, evil)
		ks.Iat = iat
		return ks
	}
	sign := func(s cose.Ed25519Signer, ks Keyset) []byte {
		t.Helper()
		out, err := SignKeyset(ctx, s, ks)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for name, c := range map[string]struct {
		b   []byte
		now time.Time
		ok  bool
	}{
		"valid signer":               {sign(a, next(1_760_000_100)), ksNow, true},
		"expired signer":             {sign(a, next(1_760_000_200)), ksNow, false},
		"expired signer, future iat": {sign(a, next(999_999_999_999)), ksNow, false},
		"other valid signer":         {sign(b, next(1_760_000_300)), ksNow, true},
		"iat before pinned":          {sign(b, next(1_759_999_999)), ksNow, false},
		"iat in the future":          {sign(b, next(1_760_000_500+ClockSkewSeconds+1)), ksNow, false},
		"iat within skew":            {sign(b, next(1_760_000_500+ClockSkewSeconds)), ksNow, true},
		"zero now":                   {sign(b, next(1_760_000_300)), time.Time{}, false},
	} {
		_, err := VerifyKeyset(c.b, pinned, c.now)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, c.ok)
		}
	}
	notYet := keysetFor(1, a)
	notYet.Keys[0].Nbf = 1_760_000_400
	if _, err := VerifyKeyset(sign(a, next(1_760_000_300)), notYet, ksNow); err == nil {
		t.Error("keyset signed by a key before its nbf accepted")
	}
}

func TestKeyset(t *testing.T) {
	a, b, c := signerFor("a"), signerFor("b"), signerFor("c")
	pinned := keysetFor(1, a)
	next := keysetFor(2, a, b)
	signed, err := SignKeyset(ctx, a, next)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyKeyset(signed, pinned, ksNow)
	if err != nil || got.Seq != 2 || len(got.Keys) != 2 {
		t.Fatalf("VerifyKeyset: %v", err)
	}
	// Signed by an unpinned key.
	bySelf, _ := SignKeyset(ctx, c, keysetFor(2, c))
	if _, err := VerifyKeyset(bySelf, pinned, ksNow); err == nil {
		t.Error("keyset signed by an unpinned key accepted")
	}
	// Not newer.
	same, _ := SignKeyset(ctx, a, keysetFor(1, a, b))
	if _, err := VerifyKeyset(same, pinned, ksNow); err == nil {
		t.Error("keyset with the same seq accepted")
	}
	// Another workspace.
	ot := keysetFor(3, a)
	ot.Wsp = "wsp_02"
	otb, _ := SignKeyset(ctx, a, ot)
	if _, err := VerifyKeyset(otb, pinned, ksNow); err == nil {
		t.Error("keyset for another workspace accepted")
	}
	// A grant is never read as a keyset.
	gb, _ := Sign(ctx, a, sampleGrant())
	if _, err := VerifyKeyset(gb, pinned, ksNow); err == nil {
		t.Error("grant accepted as keyset")
	}
	// Shape.
	dup := keysetFor(2, a, a)
	if _, err := SignKeyset(ctx, a, dup); err == nil {
		t.Error("duplicate kid accepted")
	}
	if _, err := SignKeyset(ctx, a, Keyset{V: 1, Wsp: "ten_01", Seq: 1}); err == nil {
		t.Error("empty keyset accepted")
	}
	// DecodeKeyset reads without verifying.
	if ks, err := DecodeKeyset(bySelf); err != nil || ks.Keys[0].Kid != c.Kid {
		t.Errorf("DecodeKeyset: %v", err)
	}
}

func TestTrustBundle(t *testing.T) {
	a := signerFor("a")
	ksb, _ := SignKeyset(ctx, a, keysetFor(1, a))
	tb := TrustBundle{V: 1, Wsp: "ten_01", Keyset: ksb, BrokerCA: []byte{0x30, 0x03, 0x02, 0x01, 0x01}, GatewayIdentity: h32("gid")}
	enc, err := EncodeTrustBundle(tb)
	if err != nil {
		t.Fatal(err)
	}
	hash := TrustBundleHash(enc)
	got, ks, err := DecodeTrustBundle(enc, hash)
	if err != nil || got.Wsp != "ten_01" || ks.Keys[0].Kid != "gk_a" {
		t.Fatalf("DecodeTrustBundle: %v", err)
	}
	if _, _, err := DecodeTrustBundle(enc, h32("other")); err == nil {
		t.Error("hash mismatch accepted")
	}
	other := tb
	other.Wsp = "wsp_02"
	enc2, _ := EncodeTrustBundle(other)
	if _, _, err := DecodeTrustBundle(enc2, TrustBundleHash(enc2)); err == nil {
		t.Error("bundle whose keyset is for another workspace accepted")
	}
}

func brokerSigner() cose.Ed25519Signer {
	priv := ed25519.NewKeyFromSeed(seed("broker-identity"))
	return cose.Ed25519Signer{Kid: BrokerID(priv.Public().(ed25519.PublicKey)), Priv: priv}
}

func sampleReceipt() Receipt {
	return Receipt{V: 1, Brk: brokerSigner().Kid, Gid: bytes.Repeat([]byte{0x11}, 16), Call: "call_01", RH: h32("rh"),
		St: 201, Out: "ok", Aid: "apr_01", RespD: h32("resp"), T0: 1_760_000_100_000, T1: 1_760_000_100_250}
}

func TestReceipt(t *testing.T) {
	brk := brokerSigner()
	b, err := SignReceipt(ctx, brk, sampleReceipt())
	if err != nil {
		t.Fatal(err)
	}
	r, err := VerifyReceipt(b, brk.Priv.Public().(ed25519.PublicKey))
	if err != nil || r.St != 201 {
		t.Fatalf("VerifyReceipt: %v", err)
	}
	if _, err := VerifyReceipt(b, pubOf(signerFor("a"))); err == nil {
		t.Error("receipt verified with another key")
	}
	wrongKid := cose.Ed25519Signer{Kid: "brk_other", Priv: brk.Priv}
	if _, err := SignReceipt(ctx, wrongKid, sampleReceipt()); err == nil {
		t.Error("receipt signed under another broker id")
	}
	// Broker A's key signing a receipt that claims to be broker B is refused.
	impostor := cose.Ed25519Signer{Kid: "brk_bbbbbbbbbbbbbbbbbbbbbbbbbb", Priv: brk.Priv}
	claimB := sampleReceipt()
	claimB.Brk = impostor.Kid
	if ib, err := SignReceipt(ctx, impostor, claimB); err != nil {
		t.Fatal(err)
	} else if _, err := VerifyReceipt(ib, brk.Priv.Public().(ed25519.PublicKey)); err == nil {
		t.Error("receipt for another broker id accepted")
	}
	if _, err := VerifyReceipt(b, nil); err == nil {
		t.Error("nil key accepted")
	}
	for name, m := range map[string]func(*Receipt){
		"refused without code": func(r *Receipt) { r.Out = "refused" },
		"ok with code":         func(r *Receipt) { r.Ref = "x" },
		"unknown outcome":      func(r *Receipt) { r.Out = "maybe" },
		"t1 before t0":         func(r *Receipt) { r.T1 = r.T0 - 1 },
		"short respd":          func(r *Receipt) { r.RespD = r.RespD[:1] },
	} {
		r := sampleReceipt()
		m(&r)
		if ValidateReceipt(r) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ref := sampleReceipt()
	ref.Out, ref.Ref, ref.St = "refused", RefusalFenceViolation, 0
	if ValidateReceipt(ref) != nil {
		t.Error("refused receipt with code refused")
	}
}

// TestReceiptV2 covers receipt version 2 (api/cddl/receipt.cddl): op and con for calls, src for polls, and that
// a v1 receipt still encodes and verifies exactly as before.
func TestReceiptV2(t *testing.T) {
	brk := brokerSigner()
	pub := brk.Priv.Public().(ed25519.PublicKey)
	v1, err := SignReceipt(ctx, brk, sampleReceipt())
	if err != nil {
		t.Fatal(err)
	}
	m, err := cose.Parse(v1, ReceiptContentType)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"op", "con", "src"} {
		if bytes.Contains(m.Payload, []byte(k)) {
			t.Errorf("a v1 receipt encodes %q", k)
		}
	}
	call := sampleReceipt()
	call.V, call.Op, call.Con = ReceiptV2, "github.issue.comment@1", "con_01"
	poll := sampleReceipt()
	poll.V, poll.Op, poll.Con, poll.Src, poll.Call, poll.Aid = ReceiptV2, "gitlab.issue.list@1", "con_01", "src_01", ReceiptCallPoll, ""
	for name, r := range map[string]Receipt{"call": call, "poll": poll} {
		b, err := SignReceipt(ctx, brk, r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := VerifyReceipt(b, pub)
		if err != nil || got.Op != r.Op || got.Con != r.Con || got.Src != r.Src || got.V != ReceiptV2 {
			t.Fatalf("%s: VerifyReceipt = %+v, %v", name, got, err)
		}
	}
	for name, m := range map[string]func(*Receipt){
		"v1 with op":          func(r *Receipt) { r.Op = "x@1" },
		"v1 with con":         func(r *Receipt) { r.Con = "con_01" },
		"v1 with src":         func(r *Receipt) { r.Src = "src_01"; r.Call = ReceiptCallPoll; r.Aid = "" },
		"v2 without op":       func(r *Receipt) { r.V, r.Con = ReceiptV2, "con_01" },
		"v2 without con":      func(r *Receipt) { r.V, r.Op = ReceiptV2, "x@1" },
		"v3":                  func(r *Receipt) { r.V, r.Op, r.Con = 3, "x@1", "con_01" },
		"poll with approval":  func(r *Receipt) { r.V, r.Op, r.Con, r.Src, r.Call = ReceiptV2, "x@1", "c", "src_01", ReceiptCallPoll },
		"poll with a call id": func(r *Receipt) { r.V, r.Op, r.Con, r.Src, r.Aid = ReceiptV2, "x@1", "c", "src_01", "" },
		"poll without source": func(r *Receipt) { r.V, r.Op, r.Con, r.Call, r.Aid = ReceiptV2, "x@1", "c", ReceiptCallPoll, "" },
	} {
		r := sampleReceipt()
		m(&r)
		if ValidateReceipt(r) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeyWrapperSigner(t *testing.T) {
	kw := &fakeKW{priv: ed25519.NewKeyFromSeed(seed("kw"))}
	s := KeyWrapperSigner(kw, keywrap.KeyRef{Backend: "fake", KeyID: "k"}, "gk_kw")
	b, err := Sign(ctx, s, func() Grant { g := sampleGrant(); g.Kid = ""; return g }())
	if err != nil {
		t.Fatal(err)
	}
	ks := Keyset{V: 1, Wsp: "ten_01", Seq: 1, Keys: []KeysetKey{{Kid: "gk_kw", Alg: AlgEd25519, Pub: kw.priv.Public().(ed25519.PublicKey)}}}
	if _, err := Verify(b, ks); err != nil {
		t.Fatal(err)
	}
}

type fakeKW struct {
	keywrap.KeyWrapper
	priv ed25519.PrivateKey
}

func (f *fakeKW) Sign(_ context.Context, _ keywrap.KeyRef, m []byte) ([]byte, error) {
	return ed25519.Sign(f.priv, m), nil
}

func TestEqualHash(t *testing.T) {
	if !EqualHash(h32("a"), h32("a")) || EqualHash(h32("a"), h32("b")) || EqualHash(nil, nil) || EqualHash([]byte{1}, []byte{1}) {
		t.Fatal("EqualHash")
	}
}

func FuzzVerify(f *testing.F) {
	a := signerFor("a")
	ks := keysetFor(1, a)
	good, _ := Sign(ctx, a, sampleGrant())
	f.Add(good)
	ksb, _ := SignKeyset(ctx, a, ks)
	f.Add(ksb)
	f.Add([]byte{0xd2, 0x84, 0x40, 0xa0, 0x40, 0x40})
	f.Fuzz(func(t *testing.T, b []byte) {
		g, err := Verify(b, ks)
		if err != nil {
			if c := RefusalCode(err); c != RefusalGrantInvalid && c != RefusalUnknownKid {
				t.Fatalf("unexpected code %q", c)
			}
			return
		}
		// Anything accepted is a valid grant whose re-signing gives the same bytes (Ed25519 is deterministic).
		if Validate(g) != nil {
			t.Fatal("accepted an invalid grant")
		}
		again, err := Sign(ctx, a, g)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("accepted a second encoding")
		}
	})
}

func FuzzDecode(f *testing.F) {
	p, _ := Encode(sampleGrant())
	f.Add(p)
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		g, err := Decode(b)
		if err != nil {
			return
		}
		again, err := Encode(g)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatal("decode accepted a non-canonical or invalid payload")
		}
	})
}

func TestBrokerID(t *testing.T) {
	// Same derivation as gateway/internal/core/ids.BrokerIDFromKey.
	id := BrokerID(ed25519.NewKeyFromSeed(seed("broker-identity")).Public().(ed25519.PublicKey))
	if len(id) != 30 || id[:4] != "brk_" || strings.ToLower(id) != id {
		t.Fatalf("BrokerID = %q", id)
	}
}

// A continuation's exact response hash survives signing and is accepted only on an MCP action.
func TestMCPReplyHashBelongsOnlyToMCP(t *testing.T) {
	g := sampleGrant()
	reply := bytes.Repeat([]byte{7}, 32)
	g.Act = Action{K: ActionMCP, Srv: "synthetic", Tool: "read", TDH: make([]byte, 32), AH: make([]byte, 32), Egress: "read", Reply: reply}
	signed, err := Sign(ctx, signerFor("a"), g)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Verify(signed, keysetFor(1, signerFor("a")))
	if err != nil || !bytes.Equal(decoded.Act.Reply, reply) {
		t.Fatal("reply hash changed")
	}
	for _, n := range []int{0, 31, 33} {
		g.Act.Reply = make([]byte, n)
		if _, err := Encode(g); err == nil {
			t.Fatalf("accepted %d-byte reply hash", n)
		}
	}
	g = sampleGrant()
	g.Act.Reply = reply
	if _, err := Encode(g); err == nil {
		t.Fatal("accepted MCP reply on HTTP action")
	}
}
