package tunnelhub

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
)

func signedGrant(t *testing.T, xfer string) []byte {
	t.Helper()
	g := grant.Grant{
		V: grant.Version, Kid: "gk_a", Iss: "https://kelso.example.org", Aud: "brk_aaaa", Wsp: "wsp_01",
		Gid: bytes.Repeat([]byte{0x11}, 16), Iat: 1_760_000_100, Exp: 1_760_000_160, Call: "call_01", Con: "con_x",
		Act: grant.Action{K: grant.ActionHTTP, Op: "demo.file.download@1", Slot: "default",
			RH: bytes.Repeat([]byte{1}, 32), DH: bytes.Repeat([]byte{2}, 32), Xfer: xfer},
		Cls:   grant.Class{Kind: "read", Eff: []grant.Effect{}},
		Chain: grant.Chain{Root: "usr_01", Leaf: "agt_01", H: bytes.Repeat([]byte{3}, 32)},
		Dec:   grant.Decision{Out: "allow", PV: bytes.Repeat([]byte{4}, 32), Rules: []string{}},
	}
	s := cose.Ed25519Signer{Kid: "gk_a", Priv: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))}
	b, err := grant.Sign(context.Background(), s, g)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFilePeer(t *testing.T) {
	file, plain := signedGrant(t, grant.XferBody), signedGrant(t, "")
	for _, c := range []struct {
		name   string
		signed []byte
		fp     uint32
		want   problem.Code
	}{
		{"xfer to a broker without the file protocol", file, 0, problem.BrokerUpgradeNeeded},
		{"xfer to a file broker", file, 1, ""},
		{"xfer to a later broker", file, 2, ""},
		{"plain to a broker without the file protocol", plain, 0, ""},
		{"plain to a file broker", plain, 1, ""},
		{"no grant", nil, 0, ""},
		{"garbage", []byte{0xa0}, 0, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := filePeer(c.signed, c.fp)
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if kelso.CodeOf(err) != c.want {
				t.Fatalf("filePeer = %v, want %s", err, c.want)
			}
		})
	}
}
