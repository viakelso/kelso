package poolwire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"slices"
	"testing"
)

var update = flag.Bool("update-vectors", false, "rewrite api/testvectors/pool.json")

const vectorFile = "../../api/testvectors/pool.json"

type vectors struct {
	Offer struct {
		Seed      string `json:"identity_seed"`
		Pool      string `json:"pool"`
		Epoch     uint64 `json:"epoch"`
		Nonce     string `json:"nonce"`
		Enrolment string `json:"enrolment"`
		Workspace string `json:"workspace"`
		Broker    string `json:"broker"`
		App       string `json:"app"`
		Sealing   string `json:"sealing_pub"`
		Sig       string `json:"sealing_pub_sig"`
		CSR       string `json:"csr"`
		Message   string `json:"message"`
		Signature string `json:"signature"`
	} `json:"offer"`
	Lists []struct {
		Highest uint64       `json:"highest"`
		Retired []Retirement `json:"retired"`
		Digest  string       `json:"digest"`
	} `json:"lists"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The pool and the gateway are released apart, so a changed message or digest would stop every store of the other version.
func TestVectors(t *testing.T) {
	b, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(unhex(t, v.Offer.Seed))
	o := Offer{Pool: v.Offer.Pool, Epoch: v.Offer.Epoch, Nonce: unhex(t, v.Offer.Nonce), Enrolment: v.Offer.Enrolment,
		Workspace: v.Offer.Workspace, Broker: v.Offer.Broker, App: v.Offer.App, Identity: key.Public().(ed25519.PublicKey),
		Sealing: unhex(t, v.Offer.Sealing), SealingSig: unhex(t, v.Offer.Sig), CSR: unhex(t, v.Offer.CSR)}
	msg := hex.EncodeToString(OfferMessage(o))
	sig := hex.EncodeToString(ed25519.Sign(key, OfferMessage(o)))
	if *update {
		v.Offer.Message, v.Offer.Signature = msg, sig
		for i, l := range v.Lists {
			v.Lists[i].Digest = hex.EncodeToString(List{l.Highest, l.Retired}.Digest())
		}
		out, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorFile, append(out, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	if msg != v.Offer.Message || sig != v.Offer.Signature || !VerifyOffer(o, unhex(t, v.Offer.Signature)) {
		t.Errorf("offer: message %s, signature %s", msg, sig)
	}
	for i, l := range v.Lists {
		if d := hex.EncodeToString(List{l.Highest, l.Retired}.Digest()); d != l.Digest {
			t.Errorf("list %d: digest %s, want %s", i, d, l.Digest)
		}
	}
}

// Each field is signed. Otherwise one offer could be used for another store, app, pool or connection.
func TestOfferSignsEveryField(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	good := Offer{Pool: "brk_pool", Epoch: 7, Nonce: bytes.Repeat([]byte{1}, NonceSize), Enrolment: "enr_1", Workspace: "wsp_1",
		Broker: "brk_1", App: "app_1", Identity: pub, Sealing: []byte("s"), SealingSig: []byte("g"), CSR: []byte("c")}
	sig := ed25519.Sign(key, OfferMessage(good))
	if !VerifyOffer(good, sig) {
		t.Fatal("a good offer is refused")
	}
	for name, change := range map[string]func(*Offer){
		"pool": func(o *Offer) { o.Pool = "brk_other" }, "epoch": func(o *Offer) { o.Epoch++ },
		"nonce": func(o *Offer) { o.Nonce = make([]byte, NonceSize) }, "enrolment": func(o *Offer) { o.Enrolment = "enr_2" },
		"workspace": func(o *Offer) { o.Workspace = "wsp_2" }, "broker": func(o *Offer) { o.Broker = "brk_2" },
		"app": func(o *Offer) { o.App = "" }, "sealing key": func(o *Offer) { o.Sealing = []byte("t") },
		"its signature": func(o *Offer) { o.SealingSig = nil }, "csr": func(o *Offer) { o.CSR = []byte("d") },
		"no identity":      func(o *Offer) { o.Identity = nil },
		"a moved boundary": func(o *Offer) { o.Enrolment, o.Workspace = "enr_1w", "sp_1" },
	} {
		o := good
		change(&o)
		if VerifyOffer(o, sig) {
			t.Errorf("another %s: accepted", name)
		}
	}
}

func many(n int) List {
	l := List{Highest: uint64(n)}
	for i := range n {
		l.Retired = append(l.Retired, Retirement{"con_" + hex.EncodeToString([]byte{byte(i >> 8), byte(i)}), "default", uint64(i) + 1})
	}
	return l
}

func TestListsTravelInParts(t *testing.T) {
	for _, n := range []int{0, 1, PerPart, 2*PerPart + 1} {
		l := many(n)
		parts := l.Parts()
		var c Collector
		if _, err := c.Add(l.Highest, parts[0], 0, uint32(len(parts))); err != nil {
			t.Fatal(err)
		}
		var got *List
		for i, p := range parts { // begins anew: the sender started again
			var err error
			if got, err = c.Add(l.Highest, p, uint32(i), uint32(len(parts))); err != nil || (got != nil) != (i == len(parts)-1) {
				t.Fatalf("%d entries, part %d: %v, %v", n, i, got != nil, err)
			}
		}
		if !slices.Equal(got.Retired, l.Retired) || !bytes.Equal(got.Digest(), l.Digest()) {
			t.Fatalf("%d entries came back changed", n)
		}
	}
	a := List{5, []Retirement{{"con_a", "default", 1}, {"con_b", "default", 2}}}
	b := List{5, []Retirement{a.Retired[1], a.Retired[0]}}
	if !bytes.Equal(a.Digest(), b.Digest()) {
		t.Error("the digest depends on the order")
	}
}

// A list that isn't whole would open a store without an order.
func TestIncompleteListIsRefused(t *testing.T) {
	r := []Retirement{{"con_a", "default", 1}}
	type part struct {
		highest     uint64
		rs          []Retirement
		part, parts uint32
	}
	for name, ps := range map[string][]part{
		"a part is missing":     {{9, r, 0, 3}, {9, nil, 2, 3}},
		"begins in the middle":  {{9, r, 1, 2}},
		"another count":         {{9, r, 0, 2}, {9, nil, 1, 3}},
		"another highest":       {{9, r, 0, 2}, {8, nil, 1, 2}},
		"no parts":              {{9, r, 0, 0}},
		"too many parts":        {{9, r, 0, MaxParts + 1}},
		"too much in one":       {{9, many(PerPart + 1).Retired, 0, 1}},
		"a slot twice":          {{9, append(slices.Clone(r), r...), 0, 1}},
		"above the highest":     {{0, r, 0, 1}},
		"number zero":           {{9, []Retirement{{"con_a", "default", 0}}, 0, 1}},
		"no slot":               {{9, []Retirement{{"con_a", "", 1}}, 0, 1}},
		"an impossible highest": {{1 << 53, nil, 0, 1}},
	} {
		var c Collector
		var err error
		for _, p := range ps {
			if _, err = c.Add(p.highest, p.rs, p.part, p.parts); err != nil {
				break
			}
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}
