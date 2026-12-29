package gatewayid

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"

	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

var ctx = context.Background()

// key returns a deterministic identity key for label.
func key(label string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("kelso-testvector\x00gatewayid-" + label))
	return ed25519.NewKeyFromSeed(s[:])
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func spki(label string) []byte {
	s := sha256.Sum256([]byte("spki-" + label))
	return s[:]
}

const origin = "https://kelso.example.org"

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func binding(spkis ...[]byte) Binding {
	return Binding{V: 1, Origin: origin, SPKI: spkis, Iat: uint64(t0.Unix()), Exp: uint64(t0.Add(7 * 24 * time.Hour).Unix())}
}

func mustSign(t testing.TB, k ed25519.PrivateKey, b Binding) []byte {
	t.Helper()
	out, err := SignBinding(ctx, NewSigner(k), b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// rawSign signs any payload under the binding content type, bypassing validation, to test the verifier alone.
func rawSign(t testing.TB, k ed25519.PrivateKey, kid, contentType string, payload any) []byte {
	t.Helper()
	p, err := dcbor.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := cose.Sign(ctx, cose.Ed25519Signer{Kid: kid, Priv: k}, contentType, p)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerifyBinding(t *testing.T) {
	id, other := key("a"), key("b")
	cur, next := spki("current"), spki("next")
	good := mustSign(t, id, binding(cur, next))
	long := binding(cur)
	long.Exp = long.Iat + uint64(31*24*3600)
	wrongV := binding(cur)
	wrongV.V = 2
	for name, c := range map[string]struct {
		pub    ed25519.PublicKey
		b      []byte
		origin string
		spki   []byte
		now    time.Time
		want   error
	}{
		"current key":           {pubOf(id), good, origin, cur, t0, nil},
		"next key":              {pubOf(id), good, origin, next, t0.Add(time.Hour), nil},
		"canonical variants":    {pubOf(id), good, "https://KELSO.example.org:443/", cur, t0, nil},
		"small clock lag":       {pubOf(id), good, origin, cur, t0.Add(-ClockSkew), nil},
		"unlisted key":          {pubOf(id), good, origin, spki("attacker"), t0, ErrBindingMissing},
		"another identity":      {pubOf(other), good, origin, cur, t0, ErrBindingMissing},
		"another origin":        {pubOf(id), good, "https://kelso.example.org:8443", cur, t0, ErrBindingMissing},
		"http origin":           {pubOf(id), good, "http://kelso.example.org", cur, t0, ErrBindingMissing},
		"expired":               {pubOf(id), good, origin, cur, t0.Add(7 * 24 * time.Hour), ErrBindingExpired},
		"not yet valid":         {pubOf(id), good, origin, cur, t0.Add(-ClockSkew - time.Second), ErrBindingExpired},
		"empty":                 {pubOf(id), nil, origin, cur, t0, ErrBindingMissing},
		"truncated":             {pubOf(id), good[:len(good)-1], origin, cur, t0, ErrBindingMissing},
		"signed by another key": {pubOf(id), rawSign(t, other, string(pubOf(id)), BindingContentType, binding(cur)), origin, cur, t0, ErrBindingMissing},
		"kid is another key":    {pubOf(id), rawSign(t, id, string(pubOf(other)), BindingContentType, binding(cur)), origin, cur, t0, ErrBindingMissing},
		"short kid":             {pubOf(id), rawSign(t, id, "gid", BindingContentType, binding(cur)), origin, cur, t0, ErrBindingMissing},
		"rotation content type": {pubOf(id), rawSign(t, id, string(pubOf(id)), RotationContentType, binding(cur)), origin, cur, t0, ErrBindingMissing},
		"grant content type":    {pubOf(id), rawSign(t, id, string(pubOf(id)), "application/kelso-grant+cbor", binding(cur)), origin, cur, t0, ErrBindingMissing},
		"lifetime over 30 days": {pubOf(id), rawSign(t, id, string(pubOf(id)), BindingContentType, long), origin, cur, t0, ErrBindingMissing},
		"version 2":             {pubOf(id), rawSign(t, id, string(pubOf(id)), BindingContentType, wrongV), origin, cur, t0, ErrBindingMissing},
		"zero now":              {pubOf(id), good, origin, cur, time.Time{}, ErrBindingMissing},
		"short presented hash":  {pubOf(id), good, origin, cur[:31], t0, ErrBindingMissing},
	} {
		t.Run(name, func(t *testing.T) {
			err := VerifyBinding(c.pub, c.b, c.origin, c.spki, c.now)
			switch {
			case c.want == nil && err != nil:
				t.Fatalf("refused: %v", err)
			case c.want != nil && !errors.Is(err, c.want):
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if err != nil && !IsBindingError(err) {
				t.Fatalf("%v is not a binding error", err)
			}
		})
	}
}

// TestVerifyBindingRejectsNonCanonicalPayload: the same values in a non-deterministic encoding (keys out of order)
// are refused, so one binding has one encoding.
func TestVerifyBindingRejectsNonCanonicalPayload(t *testing.T) {
	id := key("a")
	b := binding(spki("x"))
	// A map with the keys in reverse order, signed properly.
	m := []byte{0xa5}
	enc := func(v any) []byte { out, _ := dcbor.Marshal(v); return out }
	for _, kv := range [][2]any{{"v", b.V}, {"spki", b.SPKI}, {"origin", b.Origin}, {"iat", b.Iat}, {"exp", b.Exp}} {
		m = append(m, enc(kv[0])...)
		m = append(m, enc(kv[1])...)
	}
	if bytes.Equal(m, BindingMessage(b)) {
		t.Fatal("test encoding happens to be canonical")
	}
	signed, err := cose.Sign(ctx, NewSigner(id), BindingContentType, m)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyBinding(pubOf(id), signed, origin, spki("x"), t0); !errors.Is(err, ErrBindingMissing) {
		t.Fatalf("non-canonical payload: %v", err)
	}
}

func TestSignBindingValidates(t *testing.T) {
	id := key("a")
	dup := binding(spki("x"), spki("x"))
	for name, mut := range map[string]func(*Binding){
		"version":         func(b *Binding) { b.V = 0 },
		"no keys":         func(b *Binding) { b.SPKI = nil },
		"too many keys":   func(b *Binding) { b.SPKI = make([][]byte, MaxSPKI+1) },
		"short hash":      func(b *Binding) { b.SPKI = [][]byte{make([]byte, 31)} },
		"duplicate":       func(b *Binding) { *b = dup },
		"exp before iat":  func(b *Binding) { b.Exp = b.Iat },
		"over 30 days":    func(b *Binding) { b.Exp = b.Iat + uint64(MaxBindingLifetime/time.Second) + 1 },
		"path in origin":  func(b *Binding) { b.Origin = origin + "/x" },
		"port 443":        func(b *Binding) { b.Origin = origin + ":443" },
		"upper case host": func(b *Binding) { b.Origin = "https://Kelso.example.org" },
		"http":            func(b *Binding) { b.Origin = "http://kelso.example.org" },
		"far future":      func(b *Binding) { b.Iat, b.Exp = maxTime, maxTime+1 },
	} {
		b := binding(spki("x"))
		mut(&b)
		if _, err := SignBinding(ctx, NewSigner(id), b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Exactly 30 days is allowed.
	b := binding(spki("x"))
	b.Exp = b.Iat + uint64(MaxBindingLifetime/time.Second)
	if _, err := SignBinding(ctx, NewSigner(id), b); err != nil {
		t.Fatal(err)
	}
	// A signer whose kid isn't the identity key is refused.
	if _, err := SignBinding(ctx, cose.Ed25519Signer{Kid: "k1", Priv: id}, binding(spki("x"))); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad kid: %v", err)
	}
}

func TestInspectBinding(t *testing.T) {
	id := key("a")
	b := binding(spki("x"))
	got, err := InspectBinding(mustSign(t, id, b))
	if err != nil || got.Origin != b.Origin || got.Exp != b.Exp || !bytes.Equal(got.SPKI[0], b.SPKI[0]) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := InspectBinding([]byte{0xd2}); !errors.Is(err, ErrBindingMissing) {
		t.Fatal(err)
	}
}

func TestCanonicalOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://kelso.example.org":          "https://kelso.example.org",
		"https://KELSO.Example.ORG/":         "https://kelso.example.org",
		"https://kelso.example.org:443":      "https://kelso.example.org",
		"https://kelso.example.org:8443/":    "https://kelso.example.org:8443",
		"https://127.0.0.1:9000":             "https://127.0.0.1:9000",
		"https://[::1]:9000":                 "https://[::1]:9000",
		"https://[::1]":                      "https://[::1]",
		"http://kelso.example.org":           "",
		"https://kelso.example.org/path":     "",
		"https://user@kelso.example.org":     "",
		"https://kelso.example.org?q":        "",
		"https://kelso.example.org#f":        "",
		"https://":                           "",
		"kelso.example.org":                  "",
		"https:kelso.example.org":            "",
		"https://kelso.example.org:443/?":    "",
		"https://kelso.example.org:443/%2e/": "",
	} {
		got, err := CanonicalOrigin(in)
		if (err != nil) != (want == "") || got != want {
			t.Errorf("CanonicalOrigin(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestFingerprint(t *testing.T) {
	gid := GID(pubOf(key("a")))
	fp := Fingerprint(gid)
	if !strings.HasPrefix(fp, FingerprintPrefix) || len(fp) != len(FingerprintPrefix)+52 || strings.ToLower(fp) != fp {
		t.Fatalf("%q", fp)
	}
	for _, typed := range []string{fp, " " + strings.ToUpper(fp) + "\n", strings.TrimPrefix(fp, FingerprintPrefix)} {
		got, err := ParseFingerprint(typed)
		if err != nil || !EqualGID(got, gid) {
			t.Errorf("ParseFingerprint(%q) = %x, %v", typed, got, err)
		}
	}
	for _, bad := range []string{"", FingerprintPrefix, fp[:len(fp)-1], fp + "a", "kelso-gw:" + strings.Repeat("1", 52), "sha256:" + fp[len(FingerprintPrefix):]} {
		if _, err := ParseFingerprint(bad); err == nil {
			t.Errorf("ParseFingerprint(%q) accepted", bad)
		}
	}
	if EqualGID(gid, gid[:31]) || EqualGID(nil, nil) {
		t.Fatal("EqualGID accepts short values")
	}
	// The last character carries one bit; the 15 other spellings with the same bit decode to the same gid but are
	// refused.
	last := strings.IndexByte(b32alphabet, strings.ToUpper(fp[len(fp)-1:])[0])
	for v := range 32 {
		if v == last || v&16 != last&16 { // another data bit is another gid
			continue
		}
		alt := fp[:len(fp)-1] + strings.ToLower(b32alphabet[v:v+1])
		if _, err := ParseFingerprint(alt); err == nil {
			t.Errorf("ParseFingerprint(%q) accepted a non-canonical spelling", alt)
		}
	}
}

const b32alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// chain builds rotation statements k[0] → k[1] → … and returns them.
func chain(t interface{ Fatal(...any) }, keys ...ed25519.PrivateKey) [][]byte {
	var out [][]byte
	for i := 1; i < len(keys); i++ {
		r := Rotation{V: 1, Prev: GID(pubOf(keys[i-1])), Next: pubOf(keys[i]), Iat: uint64(t0.Unix()) + uint64(i)}
		s, err := SignRotation(ctx, NewSigner(keys[i-1]), r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func TestVerifyChain(t *testing.T) {
	a, b, c, d, x := key("a"), key("b"), key("c"), key("d"), key("x")
	abc := chain(t, a, b, c)
	forged := rawSign(t, x, string(pubOf(b)), RotationContentType, Rotation{V: 1, Prev: GID(pubOf(b)), Next: pubOf(d), Iat: uint64(t0.Unix()) + 9})
	byX := rawSign(t, x, string(pubOf(x)), RotationContentType, Rotation{V: 1, Prev: GID(pubOf(b)), Next: pubOf(d), Iat: uint64(t0.Unix()) + 9})
	older := rawSign(t, c, string(pubOf(c)), RotationContentType, Rotation{V: 1, Prev: GID(pubOf(c)), Next: pubOf(d), Iat: uint64(t0.Unix())})
	back := rawSign(t, c, string(pubOf(c)), RotationContentType, Rotation{V: 1, Prev: GID(pubOf(c)), Next: pubOf(a), Iat: uint64(t0.Unix()) + 9})
	asBinding := rawSign(t, b, string(pubOf(b)), BindingContentType, Rotation{V: 1, Prev: GID(pubOf(b)), Next: pubOf(c), Iat: uint64(t0.Unix()) + 2})
	for name, cs := range map[string]struct {
		pinned  []byte
		chain   [][]byte
		current ed25519.PublicKey
		ok      bool
	}{
		"same key, no chain":      {GID(pubOf(c)), nil, pubOf(c), true},
		"from the first key":      {GID(pubOf(a)), abc, pubOf(c), true},
		"from the middle":         {GID(pubOf(b)), abc, pubOf(c), true},
		"one step":                {GID(pubOf(a)), abc[:1], pubOf(b), true},
		"no chain":                {GID(pubOf(a)), nil, pubOf(c), false},
		"pinned not on chain":     {GID(pubOf(x)), abc, pubOf(c), false},
		"ends elsewhere":          {GID(pubOf(a)), abc, pubOf(d), false},
		"stops early":             {GID(pubOf(a)), abc[:1], pubOf(c), false},
		"gap":                     {GID(pubOf(a)), [][]byte{abc[0], chain(t, c, d)[0]}, pubOf(d), false},
		"reordered":               {GID(pubOf(a)), [][]byte{abc[1], abc[0]}, pubOf(b), false},
		"kid claims the old key":  {GID(pubOf(a)), [][]byte{abc[0], forged}, pubOf(d), false},
		"signed by another key":   {GID(pubOf(a)), [][]byte{abc[0], byX}, pubOf(d), false},
		"iat goes back":           {GID(pubOf(a)), append(append([][]byte{}, abc...), older), pubOf(d), false},
		"returns to an old key":   {GID(pubOf(b)), append(append([][]byte{}, abc...), back), pubOf(a), false},
		"binding as rotation":     {GID(pubOf(a)), [][]byte{abc[0], asBinding}, pubOf(c), false},
		"garbage statement":       {GID(pubOf(a)), [][]byte{abc[0], {0xd2, 0x84}}, pubOf(c), false},
		"garbage before pin":      {GID(pubOf(b)), [][]byte{{0x00}, abc[1]}, pubOf(c), false},
		"short pinned gid":        {GID(pubOf(a))[:16], abc, pubOf(c), false},
		"broken earlier link":     {GID(pubOf(c)), [][]byte{chain(t, x, d)[0], chain(t, c, d)[0]}, pubOf(d), false},
		"duplicate whole chain":   {GID(pubOf(a)), append(append([][]byte{}, abc...), abc...), pubOf(c), false},
		"too long":                {GID(pubOf(a)), make([][]byte, MaxChain+1), pubOf(c), false},
		"current key short":       {GID(pubOf(a)), abc, pubOf(c)[:31], false},
		"empty statement in list": {GID(pubOf(a)), [][]byte{abc[0], nil}, pubOf(c), false},
	} {
		t.Run(name, func(t *testing.T) {
			err := VerifyChain(cs.pinned, cs.chain, cs.current)
			if cs.ok && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !cs.ok && !errors.Is(err, ErrChain) {
				t.Fatalf("got %v, want ErrChain", err)
			}
		})
	}
}

func TestSignRotationValidates(t *testing.T) {
	a, b := key("a"), key("b")
	good := Rotation{V: 1, Prev: GID(pubOf(a)), Next: pubOf(b), Iat: 1}
	for name, mut := range map[string]func(*Rotation){
		"version":      func(r *Rotation) { r.V = 2 },
		"short prev":   func(r *Rotation) { r.Prev = r.Prev[:31] },
		"short next":   func(r *Rotation) { r.Next = r.Next[:31] },
		"same key":     func(r *Rotation) { r.Next = pubOf(a) },
		"prev not me":  func(r *Rotation) { r.Prev = GID(pubOf(b)) },
		"iat too late": func(r *Rotation) { r.Iat = maxTime + 1 },
	} {
		r := good
		r.Prev, r.Next = append([]byte{}, good.Prev...), append([]byte{}, good.Next...)
		mut(&r)
		if _, err := SignRotation(ctx, NewSigner(a), r); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDiscoveryVerify(t *testing.T) {
	a, b := key("a"), key("b")
	cur := spki("current")
	d := Discovery{IdentityPub: pubOf(b), TLSBinding: mustSign(t, b, binding(cur)), IdentityChain: chain(t, a, b)}
	// Round trip through the JSON form.
	d2, err := d.Encode().Decode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := d2.Verify(GID(pubOf(a)), origin, cur, t0)
	if err != nil || !got.Rotated || !EqualGID(got.GID, GID(pubOf(b))) {
		t.Fatalf("rotated: %+v %v", got, err)
	}
	if got, err := d2.Verify(GID(pubOf(b)), origin, cur, t0); err != nil || got.Rotated {
		t.Fatalf("pinned: %+v %v", got, err)
	}
	if _, err := d2.Verify(GID(pubOf(key("x"))), origin, cur, t0); !errors.Is(err, ErrChain) || IsBindingError(err) {
		t.Fatalf("unknown identity: %v", err)
	}
	if _, err := d2.Verify(GID(pubOf(b)), origin, spki("other"), t0); !errors.Is(err, ErrBindingMissing) {
		t.Fatalf("other TLS key: %v", err)
	}
	// A binding signed by the old key, served with the new identity: refused.
	d3 := d2
	d3.TLSBinding = mustSign(t, a, binding(cur))
	if _, err := d3.Verify(GID(pubOf(a)), origin, cur, t0); !errors.Is(err, ErrBindingMissing) {
		t.Fatalf("binding by the old key: %v", err)
	}
	if got, err := d2.VerifyFirstUse(origin, cur, t0); err != nil || got.Rotated {
		t.Fatalf("first use: %+v %v", got, err)
	}
	for name, w := range map[string]WellKnown{
		"no identity":    {TLSBinding: "AA"},
		"short identity": {IdentityPub: "AAAA", TLSBinding: "AA"},
		"no binding":     {IdentityPub: d.Encode().IdentityPub},
		"bad base64":     {IdentityPub: d.Encode().IdentityPub, TLSBinding: "!!"},
		"huge binding":   {IdentityPub: d.Encode().IdentityPub, TLSBinding: strings.Repeat("A", 2*MaxStatement)},
		"bad chain":      {IdentityPub: d.Encode().IdentityPub, TLSBinding: "AA", IdentityChain: []string{"*"}},
		"long chain":     {IdentityPub: d.Encode().IdentityPub, TLSBinding: "AA", IdentityChain: make([]string, MaxChain+1)},
	} {
		if _, err := w.Decode(); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

func TestKeyWrapperSigner(t *testing.T) {
	path := t.TempDir() + "/keys.json"
	if err := localfile.Create(path); err != nil {
		t.Fatal(err)
	}
	kw, err := localfile.New(path)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := kw.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity)
	if err != nil {
		t.Fatal(err)
	}
	s, pub, err := KeyWrapperSigner(ctx, kw, ref)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignBinding(ctx, s, binding(spki("x")))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyBinding(pub, signed, origin, spki("x"), t0); err != nil {
		t.Fatal(err)
	}
	grantRef, _ := kw.Rotate(ctx, "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", keywrap.PurposeGrantSign)
	if _, _, err := KeyWrapperSigner(ctx, kw, grantRef); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a grant key was accepted as the identity key: %v", err)
	}
}

// TestBindingProperty: any valid binding signs, verifies for each listed key inside its window, and any single
// flipped byte of the signed form is refused.
func TestBindingProperty(t *testing.T) {
	id := key("prop")
	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(1, MaxSPKI).Draw(rt, "n")
		var keys [][]byte
		for i := range n {
			h := sha256.Sum256([]byte{byte(i), byte(n)})
			keys = append(keys, h[:])
		}
		iat := rapid.Uint64Range(0, maxTime-uint64(MaxBindingLifetime/time.Second)).Draw(rt, "iat")
		life := rapid.Uint64Range(1, uint64(MaxBindingLifetime/time.Second)).Draw(rt, "life")
		b := Binding{V: 1, Origin: origin, SPKI: keys, Iat: iat, Exp: iat + life}
		signed, err := SignBinding(ctx, NewSigner(id), b)
		if err != nil {
			rt.Fatal(err)
		}
		at := time.Unix(int64(iat+rapid.Uint64Range(0, life-1).Draw(rt, "at")), 0)
		pick := keys[rapid.IntRange(0, n-1).Draw(rt, "pick")]
		if err := VerifyBinding(pubOf(id), signed, origin, pick, at); err != nil {
			rt.Fatalf("valid binding refused: %v", err)
		}
		if err := VerifyBinding(pubOf(id), signed, origin, pick, time.Unix(int64(b.Exp), 0)); !errors.Is(err, ErrBindingExpired) {
			rt.Fatalf("at exp: %v", err)
		}
		i := rapid.IntRange(0, len(signed)-1).Draw(rt, "flip")
		bad := append([]byte{}, signed...)
		bad[i] ^= byte(rapid.IntRange(1, 255).Draw(rt, "mask"))
		if err := VerifyBinding(pubOf(id), bad, origin, pick, at); err == nil {
			rt.Fatalf("flipped byte %d accepted", i)
		}
	})
}

// TestChainProperty: a chain of any length verifies from every key on it to the tip, and never to a key not at the
// tip.
func TestChainProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(2, 8).Draw(rt, "n")
		keys := make([]ed25519.PrivateKey, n)
		for i := range keys {
			keys[i] = key("chain-" + string(rune('a'+i)))
		}
		c := chain(rt, keys...)
		from := rapid.IntRange(0, n-1).Draw(rt, "from")
		if err := VerifyChain(GID(pubOf(keys[from])), c, pubOf(keys[n-1])); err != nil {
			rt.Fatalf("from %d: %v", from, err)
		}
		to := rapid.IntRange(0, n-2).Draw(rt, "to")
		if to != from {
			if err := VerifyChain(GID(pubOf(keys[from])), c, pubOf(keys[to])); err == nil {
				rt.Fatalf("chain from %d accepted a non-tip key %d", from, to)
			}
		}
	})
}
