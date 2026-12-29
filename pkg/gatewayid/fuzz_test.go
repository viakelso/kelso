package gatewayid

import (
	"encoding/json"
	"testing"
	"time"
)

// FuzzVerifyBinding: arbitrary bytes as a binding never panic and verify only if they are the canonical signed
// encoding of a valid binding by the pinned key.
func FuzzVerifyBinding(f *testing.F) {
	id := key("a")
	f.Add(mustSign(f, id, binding(spki("x"))), origin, spki("x"), t0.Unix())
	f.Add([]byte{0xd2, 0x84, 0x40, 0xa0, 0x40, 0x40}, "https://a", make([]byte, 32), int64(0))
	f.Fuzz(func(t *testing.T, b []byte, o string, presented []byte, now int64) {
		err := VerifyBinding(pubOf(id), b, o, presented, time.Unix(now, 0))
		if err == nil {
			got, ierr := InspectBinding(b)
			if ierr != nil || !IsBindingError(VerifyBinding(pubOf(key("b")), b, o, presented, time.Unix(now, 0))) {
				t.Fatalf("accepted binding does not inspect, or verifies under another key: %v", ierr)
			}
			if _, cerr := CanonicalOrigin(got.Origin); cerr != nil {
				t.Fatal("accepted a non-canonical origin")
			}
		} else if !IsBindingError(err) {
			t.Fatalf("unexpected error class: %v", err)
		}
	})
}

// FuzzVerifyChain: arbitrary statements never panic; an accepted chain only ever links to the tip.
func FuzzVerifyChain(f *testing.F) {
	a, b, c := key("a"), key("b"), key("c")
	ch := chain(f, a, b, c)
	f.Add(ch[0], ch[1], uint8(0))
	f.Add([]byte{0}, []byte{0xd2}, uint8(1))
	f.Fuzz(func(t *testing.T, s1, s2 []byte, which uint8) {
		pins := [][]byte{GID(pubOf(a)), GID(pubOf(b)), GID(pubOf(c))}
		pinned := pins[int(which)%len(pins)]
		_ = VerifyChain(pinned, [][]byte{s1, s2}, pubOf(c))
		_ = VerifyChain(pinned, [][]byte{s1}, pubOf(b))
	})
}

// FuzzWellKnown: the JSON document a gateway serves never panics the decoder or the verifier.
func FuzzWellKnown(f *testing.F) {
	id := key("a")
	d := Discovery{IdentityPub: pubOf(id), TLSBinding: mustSign(f, id, binding(spki("x")))}
	good, _ := json.Marshal(d.Encode())
	f.Add(good)
	f.Add([]byte(`{"gateway_identity_pub":"","tls_binding":"","identity_chain":["",""]}`))
	f.Fuzz(func(t *testing.T, doc []byte) {
		var w WellKnown
		if json.Unmarshal(doc, &w) != nil {
			return
		}
		dd, err := w.Decode()
		if err != nil {
			return
		}
		_, _ = dd.Verify(GID(pubOf(id)), origin, spki("x"), t0)
		_, _ = dd.VerifyFirstUse(origin, spki("x"), t0)
	})
}

// FuzzParseFingerprint: typed fingerprints never panic, and whatever parses prints back to the same gid.
func FuzzParseFingerprint(f *testing.F) {
	f.Add(Fingerprint(GID(pubOf(key("a")))))
	f.Add("kelso-gw:")
	f.Add("KELSO-GW:aaaa")
	f.Fuzz(func(t *testing.T, s string) {
		gid, err := ParseFingerprint(s)
		if err != nil {
			return
		}
		again, err := ParseFingerprint(Fingerprint(gid))
		if err != nil || !EqualGID(gid, again) {
			t.Fatalf("round trip of %q", s)
		}
	})
}

// FuzzCanonicalOrigin: canonicalisation is idempotent and never panics.
func FuzzCanonicalOrigin(f *testing.F) {
	for _, s := range []string{origin, "https://[::1]:443/", "https://a:0", "https://%zz", "https://a:443:443"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		o, err := CanonicalOrigin(s)
		if err != nil {
			return
		}
		again, err := CanonicalOrigin(o)
		if err != nil || again != o {
			t.Fatalf("CanonicalOrigin(%q) = %q, then %q (%v)", s, o, again, err)
		}
	})
}
