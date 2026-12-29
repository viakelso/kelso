package gatewayid

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const vectorFile = "../../api/testvectors/gatewayid.json"

type keyVector struct {
	Name        string `json:"name"`
	Seed        string `json:"seed"` // Ed25519 private key seed (test keys only)
	IdentityPub string `json:"identity_pub"`
	GID         string `json:"gid"`
	Fingerprint string `json:"fingerprint"`
}

type bindingVector struct {
	Name        string   `json:"name"`
	IdentityPub string   `json:"identity_pub"` // the pinned identity key the verifier uses
	Origin      string   `json:"origin"`       // binding payload
	SPKI        []string `json:"spki"`
	Iat         uint64   `json:"iat"`
	Exp         uint64   `json:"exp"`
	Payload     string   `json:"payload"` // deterministic CBOR
	COSE        string   `json:"cose"`    // COSE_Sign1 as served in tls_binding
	// The check: origin the client dialled, SHA-256 of the SPKI the connection presented, the client's clock.
	CheckOrigin string `json:"check_origin"`
	Presented   string `json:"presented_spki_sha256"`
	Now         int64  `json:"now"`
	Valid       bool   `json:"valid"`
	Error       string `json:"error,omitempty"` // "tls_binding_missing" or "tls_binding_expired" (both map to tls_binding_missing)
}

type rotationVector struct {
	Name    string `json:"name"`
	Prev    string `json:"prev"` // gid of the signing key
	Next    string `json:"next"` // new identity public key
	Iat     uint64 `json:"iat"`
	Payload string `json:"payload"`
	COSE    string `json:"cose"`
}

type chainVector struct {
	Name       string   `json:"name"`
	PinnedGID  string   `json:"pinned_gid"`
	Chain      []string `json:"chain"`
	CurrentPub string   `json:"current_pub"`
	Valid      bool     `json:"valid"`
}

type vectorFileT struct {
	Description string           `json:"description"`
	Keys        []keyVector      `json:"keys"`
	Bindings    []bindingVector  `json:"bindings"`
	Rotations   []rotationVector `json:"rotations"`
	Chains      []chainVector    `json:"chains"`
}

var hx = hex.EncodeToString

func seedOf(label string) []byte { return key(label).Seed() }

func buildVectors(t *testing.T) vectorFileT {
	t.Helper()
	f := vectorFileT{Description: "Gateway identity key (pkg/gatewayid, ADR-0025): gid = SHA-256(identity_pub) and its " +
		"kelso-gw: fingerprint; TLS bindings (COSE_Sign1, content type " + BindingContentType + ", kid = the identity " +
		"public key, payload dCBOR {v, origin, spki, iat, exp}) with the check a client runs; identity rotation " +
		"statements (content type " + RotationContentType + ", signed by the old key, payload {v, prev, next, iat}) and " +
		"chains. Binary values are hex; times are Unix seconds. Seeds are test keys only."}
	names := []string{"a", "b", "c", "x"}
	keys := map[string]ed25519.PrivateKey{}
	for _, n := range names {
		k := key(n)
		keys[n] = k
		gid := GID(pubOf(k))
		f.Keys = append(f.Keys, keyVector{Name: n, Seed: hx(seedOf(n)), IdentityPub: hx(pubOf(k)), GID: hx(gid), Fingerprint: Fingerprint(gid)})
	}
	cur, next := spki("current"), spki("next")
	b := binding(cur, next)
	signed := mustSign(t, keys["a"], b)
	forgedKid := rawSign(t, keys["x"], string(pubOf(keys["a"])), BindingContentType, binding(cur))
	addRaw := func(name string, pinned ed25519.PublicKey, signedBy, payload []byte, bb Binding, checkOrigin string, presented []byte, now time.Time, errCode string) {
		f.Bindings = append(f.Bindings, bindingVector{
			Name: name, IdentityPub: hx(pinned), Origin: bb.Origin, SPKI: []string{}, Iat: bb.Iat, Exp: bb.Exp,
			Payload: hx(payload), COSE: hx(signedBy), CheckOrigin: checkOrigin, Presented: hx(presented),
			Now: now.Unix(), Valid: errCode == "", Error: errCode,
		})
		v := &f.Bindings[len(f.Bindings)-1]
		for _, h := range bb.SPKI {
			v.SPKI = append(v.SPKI, hx(h))
		}
	}
	add := func(name string, pinned ed25519.PublicKey, signedBy []byte, bb Binding, checkOrigin string, presented []byte, now time.Time, errCode string) {
		addRaw(name, pinned, signedBy, BindingMessage(bb), bb, checkOrigin, presented, now, errCode)
	}
	// unchecked signs bb as it is (no validation), under content type ct, by key a.
	unchecked := func(ct string, bb Binding) []byte { return rawSign(t, keys["a"], string(pubOf(keys["a"])), ct, bb) }
	at := func(iat time.Time, life time.Duration) Binding {
		bb := binding(cur)
		bb.Iat, bb.Exp = uint64(iat.Unix()), uint64(iat.Add(life).Unix())
		return bb
	}
	week, skew := 7*24*time.Hour, ClockSkew
	add("current-key", pubOf(keys["a"]), signed, b, origin, cur, t0, "")
	add("next-key", pubOf(keys["a"]), signed, b, "https://KELSO.example.org:443/", next, t0.Add(24*time.Hour), "")
	add("unlisted-key", pubOf(keys["a"]), signed, b, origin, spki("attacker"), t0, "tls_binding_missing")
	add("other-origin", pubOf(keys["a"]), signed, b, "https://kelso.example.net", cur, t0, "tls_binding_missing")
	add("pinned-other-identity", pubOf(keys["b"]), signed, b, origin, cur, t0, "tls_binding_missing")
	add("expired", pubOf(keys["a"]), signed, b, origin, cur, time.Unix(int64(b.Exp), 0), "tls_binding_expired")
	add("forged-kid", pubOf(keys["a"]), forgedKid, binding(cur), origin, cur, t0, "tls_binding_missing")
	// Clock edges: iat may lie up to ClockSkew (300 s) ahead of the client; now must be before exp.
	ahead := at(t0.Add(skew), week)
	add("iat-ahead-within-skew", pubOf(keys["a"]), mustSign(t, keys["a"], ahead), ahead, origin, cur, t0, "")
	beyond := at(t0.Add(skew+time.Second), week)
	add("iat-ahead-beyond-skew", pubOf(keys["a"]), mustSign(t, keys["a"], beyond), beyond, origin, cur, t0, "tls_binding_expired")
	add("last-second", pubOf(keys["a"]), signed, b, origin, cur, time.Unix(int64(b.Exp)-1, 0), "")
	month := at(t0, MaxBindingLifetime)
	add("lifetime-30-days", pubOf(keys["a"]), mustSign(t, keys["a"], month), month, origin, cur, t0, "")
	long := at(t0, MaxBindingLifetime+time.Second)
	add("lifetime-over-30-days", pubOf(keys["a"]), unchecked(BindingContentType, long), long, origin, cur, t0, "tls_binding_missing")
	// Origins: the client canonicalises the URL it dialled (lower-case scheme and host, no default port, no
	// trailing slash); the binding itself must carry the canonical form.
	add("check-origin-canonicalised", pubOf(keys["a"]), signed, b, "HTTPS://Kelso.Example.Org:443", cur, t0, "")
	nc := binding(cur)
	nc.Origin = "https://Kelso.example.org:443"
	add("non-canonical-origin-in-binding", pubOf(keys["a"]), unchecked(BindingContentType, nc), nc, "https://kelso.example.org", cur, t0, "tls_binding_missing")
	// Payload shape.
	dup := binding(cur, cur)
	add("duplicate-spki", pubOf(keys["a"]), unchecked(BindingContentType, dup), dup, origin, cur, t0, "tls_binding_missing")
	v2 := binding(cur)
	v2.V = 2
	add("version-2", pubOf(keys["a"]), unchecked(BindingContentType, v2), v2, origin, cur, t0, "tls_binding_missing")
	ncp := nonCanonicalBinding(t, binding(cur))
	ncs, err := cose.Sign(ctx, cose.Ed25519Signer{Kid: string(pubOf(keys["a"])), Priv: keys["a"]}, BindingContentType, ncp)
	if err != nil {
		t.Fatal(err)
	}
	addRaw("non-canonical-payload", pubOf(keys["a"]), ncs, ncp, binding(cur), origin, cur, t0, "tls_binding_missing")
	add("rotation-content-type", pubOf(keys["a"]), unchecked(RotationContentType, b), b, origin, cur, t0, "tls_binding_missing")

	ab, err := SignRotation(ctx, NewSigner(keys["a"]), Rotation{V: 1, Prev: GID(pubOf(keys["a"])), Next: pubOf(keys["b"]), Iat: uint64(t0.Unix())})
	if err != nil {
		t.Fatal(err)
	}
	bc, err := SignRotation(ctx, NewSigner(keys["b"]), Rotation{V: 1, Prev: GID(pubOf(keys["b"])), Next: pubOf(keys["c"]), Iat: uint64(t0.Unix()) + 86400})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		name     string
		from, to string
		iat      uint64
		signed   []byte
	}{{"a-to-b", "a", "b", uint64(t0.Unix()), ab}, {"b-to-c", "b", "c", uint64(t0.Unix()) + 86400, bc}} {
		rot := Rotation{V: 1, Prev: GID(pubOf(keys[r.from])), Next: pubOf(keys[r.to]), Iat: r.iat}
		f.Rotations = append(f.Rotations, rotationVector{Name: r.name, Prev: hx(rot.Prev), Next: hx(rot.Next), Iat: r.iat, Payload: hx(RotationMessage(rot)), COSE: hx(r.signed)})
	}
	// Chains that must fail: an older statement after a newer one, a return to an earlier key, and a rotation
	// signed under the binding content type.
	ba, err := SignRotation(ctx, NewSigner(keys["b"]), Rotation{V: 1, Prev: GID(pubOf(keys["b"])), Next: pubOf(keys["a"]), Iat: uint64(t0.Unix()) + 86400})
	if err != nil {
		t.Fatal(err)
	}
	ac, err := SignRotation(ctx, NewSigner(keys["a"]), Rotation{V: 1, Prev: GID(pubOf(keys["a"])), Next: pubOf(keys["c"]), Iat: uint64(t0.Unix()) + 2*86400})
	if err != nil {
		t.Fatal(err)
	}
	bcOlder, err := SignRotation(ctx, NewSigner(keys["b"]), Rotation{V: 1, Prev: GID(pubOf(keys["b"])), Next: pubOf(keys["c"]), Iat: uint64(t0.Unix()) - 1})
	if err != nil {
		t.Fatal(err)
	}
	abAsBinding := rawSign(t, keys["a"], string(pubOf(keys["a"])), BindingContentType, Rotation{V: 1, Prev: GID(pubOf(keys["a"])), Next: pubOf(keys["b"]), Iat: uint64(t0.Unix())})
	forgedRot := rawSign(t, keys["x"], string(pubOf(keys["b"])), RotationContentType, Rotation{V: 1, Prev: GID(pubOf(keys["b"])), Next: pubOf(keys["x"]), Iat: uint64(t0.Unix()) + 86400})
	chains := []struct {
		name    string
		pinned  string
		chain   [][]byte
		current string
		valid   bool
	}{
		{"pinned-is-current", "c", nil, "c", true},
		{"from-first", "a", [][]byte{ab, bc}, "c", true},
		{"from-middle", "b", [][]byte{ab, bc}, "c", true},
		{"no-chain", "a", nil, "c", false},
		{"pinned-not-on-chain", "x", [][]byte{ab, bc}, "c", false},
		{"gap", "a", [][]byte{bc}, "c", false},
		{"forged-step", "a", [][]byte{ab, forgedRot}, "x", false},
		{"decreasing-iat", "a", [][]byte{ab, bcOlder}, "c", false},
		{"returns-to-earlier-key", "a", [][]byte{ab, ba, ac}, "c", false},
		{"binding-content-type", "a", [][]byte{abAsBinding}, "b", false},
	}
	for _, c := range chains {
		v := chainVector{Name: c.name, PinnedGID: hx(GID(pubOf(keys[c.pinned]))), Chain: []string{}, CurrentPub: hx(pubOf(keys[c.current])), Valid: c.valid}
		for _, s := range c.chain {
			v.Chain = append(v.Chain, hx(s))
		}
		f.Chains = append(f.Chains, v)
	}
	return f
}

// nonCanonicalBinding encodes bb as a CBOR map with its keys in reverse canonical order (otherwise dCBOR).
func nonCanonicalBinding(t *testing.T, bb Binding) []byte {
	t.Helper()
	entries := []struct {
		k string
		v any
	}{{"origin", bb.Origin}, {"spki", bb.SPKI}, {"iat", bb.Iat}, {"exp", bb.Exp}, {"v", bb.V}}
	out := []byte{0xa0 | byte(len(entries))}
	for _, e := range entries {
		for _, x := range []any{e.k, e.v} {
			enc, err := dcbor.Marshal(x)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, enc...)
		}
	}
	if bytes.Equal(out, BindingMessage(bb)) {
		t.Fatal("the reordered map is canonical")
	}
	return out
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVectors(t *testing.T) {
	got, err := json.MarshalIndent(buildVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *updateVectors {
		if err := os.WriteFile(filepath.Clean(vectorFile), got, 0o644); err != nil { //nolint:gosec // shared test data
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatalf("read vectors (run go test -update-vectors once): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from what pkg/gatewayid computes; the format changed", vectorFile)
	}
	// Check the file itself, as another implementation would.
	var f vectorFileT
	if err := json.Unmarshal(want, &f); err != nil {
		t.Fatal(err)
	}
	for _, k := range f.Keys {
		pub := ed25519.NewKeyFromSeed(unhex(t, k.Seed)).Public().(ed25519.PublicKey)
		if hx(pub) != k.IdentityPub || hx(GID(pub)) != k.GID || Fingerprint(GID(pub)) != k.Fingerprint {
			t.Errorf("key %s", k.Name)
		}
		if g, err := ParseFingerprint(k.Fingerprint); err != nil || hx(g) != k.GID {
			t.Errorf("key %s: fingerprint does not parse back", k.Name)
		}
	}
	for _, v := range f.Bindings {
		err := VerifyBinding(unhex(t, v.IdentityPub), unhex(t, v.COSE), v.CheckOrigin, unhex(t, v.Presented), time.Unix(v.Now, 0))
		switch {
		case v.Valid && err != nil:
			t.Errorf("binding %s refused: %v", v.Name, err)
		case !v.Valid && err == nil:
			t.Errorf("binding %s accepted", v.Name)
		case !v.Valid && v.Error != "tls_binding_missing" && v.Error != "tls_binding_expired":
			t.Errorf("binding %s: unknown error %q", v.Name, v.Error)
		case v.Error == "tls_binding_missing" && !errors.Is(err, ErrBindingMissing):
			t.Errorf("binding %s: %v", v.Name, err)
		case v.Error == "tls_binding_expired" && !errors.Is(err, ErrBindingExpired):
			t.Errorf("binding %s: %v", v.Name, err)
		}
		m, perr := cose.Parse(unhex(t, v.COSE), BindingContentType)
		if v.Valid && perr != nil || perr == nil && hx(m.Payload) != v.Payload {
			t.Errorf("binding %s: payload differs from the COSE content", v.Name)
		}
	}
	for _, v := range f.Rotations {
		m, err := cose.Parse(unhex(t, v.COSE), RotationContentType)
		if err != nil || hx(m.Payload) != v.Payload || m.Verify(ed25519.PublicKey(m.Header.Kid)) != nil {
			t.Errorf("rotation %s", v.Name)
		}
	}
	for _, v := range f.Chains {
		var chain [][]byte
		for _, s := range v.Chain {
			chain = append(chain, unhex(t, s))
		}
		err := VerifyChain(unhex(t, v.PinnedGID), chain, unhex(t, v.CurrentPub))
		if (err == nil) != v.Valid {
			t.Errorf("chain %s: valid=%v, got %v", v.Name, v.Valid, err)
		}
	}
}
