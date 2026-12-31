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
	"strings"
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
	good := Offer{Pool: "brk_pool", Epoch: 7, Nonce: bytes.Repeat([]byte{1}, NonceSize), Enrolment: id("enr_", 1), Workspace: id("wsp_", 1),
		Broker: id("brk_", 1), App: id("app_", 1), Identity: pub, Sealing: make([]byte, 32), SealingSig: make([]byte, 64), CSR: []byte("c")}
	sig := ed25519.Sign(key, OfferMessage(good))
	if !VerifyOffer(good, sig) {
		t.Fatal("a good offer is refused")
	}
	for name, change := range map[string]func(*Offer){
		"pool": func(o *Offer) { o.Pool = "brk_other" }, "epoch": func(o *Offer) { o.Epoch++ },
		"nonce": func(o *Offer) { o.Nonce = make([]byte, NonceSize) }, "enrolment": func(o *Offer) { o.Enrolment = id("enr_", 2) },
		"workspace": func(o *Offer) { o.Workspace = id("wsp_", 2) }, "broker": func(o *Offer) { o.Broker = id("brk_", 2) },
		"app": func(o *Offer) { o.App = "" }, "sealing key": func(o *Offer) { o.Sealing = bytes.Repeat([]byte{1}, 32) },
		"its signature": func(o *Offer) { o.SealingSig = bytes.Repeat([]byte{1}, 64) }, "csr": func(o *Offer) { o.CSR = []byte("d") },
		"no identity": func(o *Offer) { o.Identity = nil },
	} {
		o := good
		change(&o)
		if VerifyOffer(o, sig) {
			t.Errorf("another %s: accepted", name)
		}
	}
}

// id is an id that differs with n.
func id(prefix string, n int) string {
	return prefix + strings.Repeat("a", 25) + string(rune('a'+n))
}

// Two offers with the same bytes in other places must not have the same message.
func TestOfferMessageKeepsFieldsApart(t *testing.T) {
	if bytes.Equal(OfferMessage(Offer{Enrolment: "ab", Workspace: "c"}), OfferMessage(Offer{Enrolment: "a", Workspace: "bc"})) {
		t.Fatal("a moved boundary gives the same message")
	}
}

// An offer is kept for good, so one with something too large or of another form must not count, however well it is signed.
func TestOfferHasItsForm(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Offer){
		"nothing wrong":    func(*Offer) {},
		"long enrolment":   func(o *Offer) { o.Enrolment += "a" },
		"no workspace":     func(o *Offer) { o.Workspace = "" },
		"path":             func(o *Offer) { o.Workspace = "wsp_../../../../../../../../aa" },
		"upper case":       func(o *Offer) { o.Broker = strings.ToUpper(o.Broker) },
		"no app's id":      func(o *Offer) { o.App = "app" },
		"large csr":        func(o *Offer) { o.CSR = make([]byte, MaxCSR+1) },
		"long sealing key": func(o *Offer) { o.Sealing = make([]byte, 33) },
	} {
		o := Offer{Nonce: make([]byte, NonceSize), Enrolment: id("enr_", 1), Workspace: id("wsp_", 1), Broker: id("brk_", 1),
			App: id("app_", 1), Identity: pub, Sealing: make([]byte, 32), SealingSig: make([]byte, 64), CSR: make([]byte, MaxCSR)}
		change(&o)
		if ok := VerifyOffer(o, ed25519.Sign(key, OfferMessage(o))); ok != (name == "nothing wrong") {
			t.Errorf("%s: accepted %t", name, ok)
		}
	}
	for name, ok := range map[string]bool{
		"good": ValidBinding([]byte{1}, make([]byte, MaxTrustBundle), make([]byte, MaxGroupConfig)), "no certificate": !ValidBinding(nil, nil, nil),
		"large certificate": !ValidBinding(make([]byte, MaxCertificate+1), nil, nil), "large bundle": !ValidBinding([]byte{1}, make([]byte, MaxTrustBundle+1), nil),
		"large configuration": !ValidBinding([]byte{1}, nil, make([]byte, MaxGroupConfig+1)),
	} {
		if !ok {
			t.Errorf("binding: %s", name)
		}
	}
}

// A list is refused as soon as it is too large, before the rest of it arrived. Parts of two lists can't be mixed, or every
// store could have one waiting.
func TestCollectorIsBounded(t *testing.T) {
	long := make([]Retirement, PerPart)
	for i := range long {
		long[i] = Retirement{"con_" + strings.Repeat("a", 128), strings.Repeat("s", 64), 1}
	}
	var c Collector
	var err error
	var taken int
	for part := uint32(0); err == nil && part < MaxParts; part++ {
		if _, err = c.Add("enr", 9, long, part, MaxParts); err == nil {
			taken += List{Retired: long}.Size()
		}
	}
	if !errors.Is(err, ErrTooMuch) || taken > MaxList || taken == 0 || c.list.Retired != nil {
		t.Fatalf("%v after %d bytes, %d entries kept", err, taken, len(c.list.Retired))
	}
	one := []Retirement{{"con_a", "default", 1}}
	if _, err := c.Add("enr_1", 9, one, 0, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add("enr_2", 9, one, 1, 2); !errors.Is(err, ErrInvalid) {
		t.Fatalf("another store's part: %v, want ErrInvalid", err)
	}
	if err := (List{Highest: 9, Retired: slices.Repeat(long, 11)}).Check(); !errors.Is(err, ErrTooMuch) {
		t.Fatalf("%v, want ErrTooMuch", err)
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
		if _, err := c.Add("enr", l.Highest, parts[0], 0, uint32(len(parts))); err != nil {
			t.Fatal(err)
		}
		var got *List
		for i, p := range parts { // begins anew: the sender started again
			var err error
			if got, err = c.Add("enr", l.Highest, p, uint32(i), uint32(len(parts))); err != nil || (got != nil) != (i == len(parts)-1) {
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
		"the OAuth app's slot":  {{9, []Retirement{{"con_a", "app", 1}}, 0, 1}},
		"no connection id":      {{9, []Retirement{{"../a", "default", 1}}, 0, 1}},
		"no slot":               {{9, []Retirement{{"con_a", "", 1}}, 0, 1}},
		"an impossible highest": {{1 << 53, nil, 0, 1}},
	} {
		var c Collector
		var err error
		for _, p := range ps {
			if _, err = c.Add("enr", p.highest, p.rs, p.part, p.parts); err != nil {
				break
			}
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}
