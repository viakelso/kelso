package grant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"

	"viakelso.com/kelso/pkg/grant/cose"
)

func seed(label string) []byte {
	h := sha256.Sum256([]byte("kelso-testvector\x00" + label))
	return h[:]
}

func h32(label string) []byte { return seed("hash-" + label) }

func signerFor(label string) cose.Ed25519Signer {
	return cose.Ed25519Signer{Kid: "gk_" + label, Priv: ed25519.NewKeyFromSeed(seed("grant-key-" + label))}
}

func pubOf(s cose.Ed25519Signer) []byte { return s.Priv.Public().(ed25519.PublicKey) }

func keysetFor(seq uint64, signers ...cose.Ed25519Signer) Keyset {
	ks := Keyset{V: 1, Wsp: "ten_01", Seq: seq, Iat: 1_760_000_000}
	for _, s := range signers {
		ks.Keys = append(ks.Keys, KeysetKey{Kid: s.Kid, Alg: AlgEd25519, Pub: pubOf(s), Nbf: 1_750_000_000})
	}
	return ks
}

func u64(v uint64) *uint64 { return &v }

// sampleGrant is a valid http grant issued at 1_760_000_100.
func sampleGrant() Grant {
	return Grant{
		V: Version, Kid: "gk_a", Iss: "https://kelso.example.org", Aud: "brk_aaaa", Wsp: "ten_01",
		Gid: bytes.Repeat([]byte{0x11}, 16), Iat: 1_760_000_100, Exp: 1_760_000_160, Call: "call_01", Con: "con_github",
		Act:   Action{K: ActionHTTP, Op: "github.issue.comment.create@1", Slot: "default", RH: h32("rh"), DH: h32("dh")},
		Cls:   Class{Kind: "write", Eff: []Effect{EffectOutward}},
		Chain: Chain{Root: "usr_01", Leaf: "agt_01", H: h32("chain")},
		Dec:   Decision{Out: "ask", PV: h32("pv"), Rules: []string{"r_ask_outward"}},
		Lim:   &Limits{Tmo: u64(30_000)},
	}
}
