package seal

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/sas"
	"viakelso.com/kelso/sdk/go/api"
)

type broker struct {
	id      ed25519.PrivateKey
	sealing *ecdh.PrivateKey
}

func newBroker(t *testing.T) broker {
	t.Helper()
	_, id, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return broker{id: id, sealing: s}
}

var testNumber = []byte("0123456789abcdef")

// destination is where the test connection goes.
var destination = []string{"config host=git.example.org", "connector gitlab 1", "fence default https://git.example.org/api/v4/",
	"fence oauth https://git.example.org/oauth/token", "files default https://files.example.org/"}

func (b broker) target() api.SealTarget {
	idPub := b.id.Public().(ed25519.PublicKey)
	sealPub := b.sealing.PublicKey().Bytes()
	return api.SealTarget{
		Workspace: "wsp_a", Broker: BrokerID(idPub), Connection: "con_c", Destination: slices.Clone(destination),
		IdentityPub:   b64.EncodeToString(idPub),
		SealingPub:    b64.EncodeToString(sealPub),
		SealingPubSig: b64.EncodeToString(ed25519.Sign(b.id, sas.SealingKeyMessage(sealPub))),
		JoinTokenId:   "join_x",
		JoinGid:       b64.EncodeToString(gidA),
		Suite:         Suite,
		Number:        b64.EncodeToString(testNumber),
	}
}

// Gateway identities: A is the key brokers joined under, B its successor (A signed B), X unrelated.
var (
	gwA, gwB, gwX    = gwKey("a"), gwKey("b"), gwKey("x")
	gidA, gidB, gidX = gatewayid.GID(pub(gwA)), gatewayid.GID(pub(gwB)), gatewayid.GID(pub(gwX))
	pinnedA          = Gateway{Pinned: gidA, IdentityPub: pub(gwA)}
)

func gwKey(label string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("seal-test-gateway-" + label))
	return ed25519.NewKeyFromSeed(s[:])
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// rotatedToB is a client that pinned B after a verified rotation A → B.
func rotatedToB(t *testing.T) Gateway {
	t.Helper()
	st, err := gatewayid.SignRotation(context.Background(), gatewayid.NewSigner(gwA), gatewayid.Rotation{V: 1, Prev: gidA, Next: pub(gwB), Iat: 1})
	if err != nil {
		t.Fatal(err)
	}
	return Gateway{Pinned: gidB, IdentityPub: pub(gwB), Chain: [][]byte{st}}
}

type sealed struct {
	pub, number         []byte
	wsp, brk, con, slot string
	pt                  []byte
}

func funcs(rec *sealed) Funcs {
	return Funcs{Derive: sas.Derive, HPKE: func(pub, number []byte, wsp, brk, con, slot string, _ []string, pt []byte) ([]byte, error) {
		*rec = sealed{pub, number, wsp, brk, con, slot, bytes.Clone(pt)}
		return []byte("blob"), nil
	}}
}

func TestVerifyAndSeal(t *testing.T) {
	b := newBroker(t)
	tg := b.target()
	want, _ := sas.Derive(mustB64(tg.IdentityPub), mustB64(tg.SealingPub), gidA, tg.JoinTokenId)
	var rec sealed
	f := funcs(&rec)
	v, err := f.Verify(tg, pinnedA, "con_c", strings.ToLower(strings.ReplaceAll(want, "-", " ")), nil)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := f.Seal(v, "default", []byte("secret"))
	if err != nil || string(blob) != "blob" {
		t.Fatalf("seal: %v", err)
	}
	if !bytes.Equal(rec.pub, b.sealing.PublicKey().Bytes()) || !bytes.Equal(rec.number, testNumber) || rec.wsp != "wsp_a" || rec.brk != tg.Broker ||
		rec.con != "con_c" || rec.slot != "default" || string(rec.pt) != "secret" {
		t.Fatalf("sealed with %+v", rec)
	}
	// The pin made now verifies the same target later without the string.
	p := v.Pin()
	if _, err := f.Verify(tg, pinnedA, "con_c", "", &p); err != nil {
		t.Fatalf("pin: %v", err)
	}
	// After a verified identity rotation A → B, a broker that joined under A keeps verifying, with the same string
	// and with its pin.
	b2 := rotatedToB(t)
	if _, err := f.Verify(tg, b2, "con_c", want, nil); err != nil {
		t.Fatalf("SAS after rotation: %v", err)
	}
	if _, err := f.Verify(tg, b2, "con_c", "", &p); err != nil {
		t.Fatalf("pin after rotation: %v", err)
	}
	// A broker joined under B verifies for a client pinned to B without a chain.
	tgB := tg
	tgB.JoinGid = b64.EncodeToString(gidB)
	wantB, _ := sas.Derive(mustB64(tg.IdentityPub), mustB64(tg.SealingPub), gidB, tg.JoinTokenId)
	if _, err := f.Verify(tgB, Gateway{Pinned: gidB}, "con_c", wantB, nil); err != nil {
		t.Fatalf("joined under the pinned identity: %v", err)
	}
}

func TestVerifyRefuses(t *testing.T) {
	b, other := newBroker(t), newBroker(t)
	good := b.target()
	sasOf := func(tg api.SealTarget, gid []byte) string {
		s, _ := sas.Derive(mustB64(tg.IdentityPub), mustB64(tg.SealingPub), gid, tg.JoinTokenId)
		return s
	}
	pin := Pin{Broker: good.Broker, IdentityPub: good.IdentityPub, SealingPub: good.SealingPub}
	pinFull := Pin{Broker: good.Broker, IdentityPub: good.IdentityPub, SealingPub: good.SealingPub, JoinTokenID: good.JoinTokenId, JoinGID: good.JoinGid}
	b2 := rotatedToB(t)
	otherPin := other.target()
	// The broker's own identity key signs a different sealing key: valid signature, but not the pinned key.
	resigned := (broker{id: b.id, sealing: other.sealing}).target()
	for name, tc := range map[string]struct {
		mut func(*api.SealTarget)
		sas string
		pin *Pin
		gw  *Gateway
	}{
		"wrong SAS": {sas: "AAAAA-BBBBB-CCCCC-DDDDD"},
		"not a SAS": {sas: "x"},
		"file host shown as another": {mut: func(t *api.SealTarget) {
			t.Destination = append(t.Destination, "files default https://files.example.org\u202e/")
		}, sas: sasOf(good, gidA)},
		"no destination":                             {mut: func(t *api.SealTarget) { t.Destination = nil }, sas: sasOf(good, gidA)},
		"no server":                                  {mut: func(t *api.SealTarget) { t.Destination = t.Destination[:2] }, sas: sasOf(good, gidA)},
		"a server that shows as another":             {mut: func(t *api.SealTarget) { t.Destination[2] = "fence default https://git.example.org\u202e/" }, sas: sasOf(good, gidA)},
		"another connection":                         {mut: func(t *api.SealTarget) { t.Connection = "con_other" }, sas: sasOf(good, gidA)},
		"pin, same identity, new signed sealing key": {mut: func(t *api.SealTarget) { *t = resigned }, pin: &pin},
		"gateway swaps the sealing key":              {mut: func(t *api.SealTarget) { t.SealingPub = otherPin.SealingPub }, sas: "x"},
		"gateway swaps the whole broker, keeps the id": {mut: func(t *api.SealTarget) {
			t.IdentityPub, t.SealingPub, t.SealingPubSig = otherPin.IdentityPub, otherPin.SealingPub, otherPin.SealingPubSig
		}, sas: "x"},
		"gateway swaps the broker and its id, SAS from the real join": {mut: func(t *api.SealTarget) { *t = otherPin }, sas: sasOf(good, gidA)},
		"joined another gateway identity":                             {mut: func(t *api.SealTarget) { t.JoinGid = b64.EncodeToString(gidX) }, sas: sasOf(good, gidX)},
		"joined another identity, pinned broker":                      {mut: func(t *api.SealTarget) { t.JoinGid = b64.EncodeToString(gidX) }, pin: &pin},
		"pinned elsewhere (no chain from A)":                          {sas: sasOf(good, gidA), gw: &Gateway{Pinned: gidX, IdentityPub: pub(gwX)}},
		"pinned B, chain missing":                                     {sas: sasOf(good, gidA), gw: &Gateway{Pinned: gidB, IdentityPub: pub(gwB)}},
		"pinned B, current key not B":                                 {sas: sasOf(good, gidA), gw: &Gateway{Pinned: gidB, IdentityPub: pub(gwX), Chain: b2.Chain}},
		"descendant, not ancestor":                                    {mut: func(t *api.SealTarget) { t.JoinGid = b64.EncodeToString(gidB) }, sas: sasOf(good, gidB)},
		"SAS computed with join_gid, target says another":             {mut: func(t *api.SealTarget) { t.JoinGid = b64.EncodeToString(gidB) }, sas: sasOf(good, gidA), gw: &b2},
		"pin records another join_gid":                                {mut: func(t *api.SealTarget) { t.JoinGid = b64.EncodeToString(gidB) }, pin: &pinFull, gw: &b2},
		"pin records another join token":                              {mut: func(t *api.SealTarget) { t.JoinTokenId = "join_y" }, pin: &pinFull},
		"malformed join_gid":                                          {mut: func(t *api.SealTarget) { t.JoinGid = "AAAA" }, sas: sasOf(good, gidA)},
		"pinned keys differ":                                          {mut: func(t *api.SealTarget) { *t = otherPin }, pin: &pin},
		"neither SAS nor pin":                                         {},
		"no number, as from a gateway that knows none":                {mut: func(t *api.SealTarget) { t.Number = "" }, sas: sasOf(good, gidA)},
		"suite":              {mut: func(t *api.SealTarget) { t.Suite = "other" }, sas: sasOf(good, gidA)},
		"malformed key":      {mut: func(t *api.SealTarget) { t.IdentityPub = "!!" }, sas: sasOf(good, gidA)},
		"short sealing key":  {mut: func(t *api.SealTarget) { t.SealingPub = "AAAA" }, sas: sasOf(good, gidA)},
		"no pinned identity": {sas: sasOf(good, gidA), gw: &Gateway{}},
	} {
		t.Run(name, func(t *testing.T) {
			tg := good
			if tc.mut != nil {
				tc.mut(&tg)
			}
			gw := pinnedA
			if tc.gw != nil {
				gw = *tc.gw
			}
			var rec sealed
			if _, err := funcs(&rec).Verify(tg, gw, "con_c", tc.sas, tc.pin); err == nil {
				t.Fatal("accepted")
			} else if strings.Contains(err.Error(), tg.IdentityPub) && tg.IdentityPub != "" {
				t.Fatalf("error leaks key material: %v", err)
			}
			if rec.pt != nil {
				t.Fatal("sealed anyway")
			}
		})
	}
}

// The app slot takes only an app credential (SealApp): a bare secret is refused, as is an empty slot.
func TestSealAppSlotTakesAnAppCredential(t *testing.T) {
	var rec sealed
	v := &Target{SealingPub: make([]byte, 32)}
	for _, slot := range []string{"app", ""} {
		if _, err := funcs(&rec).Seal(v, slot, []byte("s")); err == nil {
			t.Fatalf("slot %q accepted a bare secret", slot)
		}
	}
	if _, err := funcs(&rec).SealApp(v, "app", "Iv1.x", []byte("s")); err != nil {
		t.Fatal(err)
	}
	if _, err := funcs(&rec).SealApp(v, "app", "has space", []byte("s")); err == nil {
		t.Fatal("accepted a bad client id")
	}
}

// TestDefaultPrimitives seals with pkg/hpke after a check with pkg/sas, and the broker opens the blob with its
// sealing key and the same binding; any other binding fails to open.
func TestDefaultPrimitives(t *testing.T) {
	b := newBroker(t)
	tg := b.target()
	s, err := sas.Derive(mustB64(tg.IdentityPub), mustB64(tg.SealingPub), gidA, tg.JoinTokenId)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Default.Verify(tg, pinnedA, "con_c", s, nil)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := Default.Seal(v, "default", []byte("secret"))
	if err != nil || bytes.Contains(blob, []byte("secret")) {
		t.Fatalf("seal: %v", err)
	}
	pt, err := hpke.OpenEntry(b.sealing, testNumber, "wsp_a", tg.Broker, "con_c", "default", destination, blob)
	if err != nil || string(pt) != "secret" {
		t.Fatalf("open: %v %q", err, pt)
	}
	if _, err := hpke.OpenEntry(b.sealing, testNumber, "wsp_a", tg.Broker, "con_other", "default", destination, blob); err == nil {
		t.Fatal("opened under another connection")
	}
	moved := slices.Clone(destination)
	moved[2] = "fence default https://other.example.org/api/v4/"
	if _, err := hpke.OpenEntry(b.sealing, testNumber, "wsp_a", tg.Broker, "con_c", "default", moved, blob); err == nil {
		t.Fatal("opened for another server")
	}
	if got := v.Servers("default"); !slices.Equal(got, []string{"https://git.example.org/api/v4/"}) {
		t.Errorf("servers of the default slot: %q", got)
	}
	if got := v.Servers("app"); !slices.Equal(got, []string{"https://git.example.org/oauth/token"}) {
		t.Errorf("servers of the app slot: %q", got)
	}
	if got := v.FileServers("default"); !slices.Equal(got, []string{"https://files.example.org/"}) {
		t.Errorf("file hosts of the default slot: %q", got)
	}
	if got := v.Servers("stream"); len(got) != 2 {
		t.Errorf("servers of a slot without its own: %q", got)
	}
}

// The target fetched again for a fresh number seals only what the person saw. A gateway could otherwise show one server and
// swap it after the credential was typed.
func TestAgainTakesOnlyANewNumber(t *testing.T) {
	b := newBroker(t)
	tg := b.target()
	code, err := sas.Derive(mustB64(tg.IdentityPub), mustB64(tg.SealingPub), gidA, tg.JoinTokenId)
	if err != nil {
		t.Fatal(err)
	}
	was, err := Default.Verify(tg, pinnedA, "con_c", code, nil)
	if err != nil {
		t.Fatal(err)
	}
	next := b.target()
	next.Number = b64.EncodeToString([]byte("fedcba9876543210"))
	if got, err := Default.Again(was, next, pinnedA); err != nil || string(got.Number) != "fedcba9876543210" {
		t.Errorf("a new number: %+v, %v", got, err)
	}
	other := newBroker(t).target()
	for name, mut := range map[string]func(*api.SealTarget){
		"server":       func(t *api.SealTarget) { t.Destination[2] = "fence default https://other.example.org/api/v4/" },
		"file host":    func(t *api.SealTarget) { t.Destination = t.Destination[:4] },
		"workspace":    func(t *api.SealTarget) { t.Workspace = "wsp_b" },
		"broker":       func(t *api.SealTarget) { *t = other },
		"joined again": func(t *api.SealTarget) { t.JoinTokenId = "join_y" },
	} {
		tg := b.target()
		mut(&tg)
		if _, err := Default.Again(was, tg, pinnedA); !errors.Is(err, ErrChanged) {
			t.Errorf("%s: %v, want %v", name, err, ErrChanged)
		}
	}
	tg.Connection = "con_other"
	if _, err := Default.Again(was, tg, pinnedA); !errors.Is(err, ErrMismatch) {
		t.Errorf("another connection: %v, want %v", err, ErrMismatch)
	}
}

func mustB64(s string) []byte {
	b, err := b64.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// A pending broker is verified like a seal target, without a connection: its keys, the gateway identity it joined
// and the string its host printed.
// A pinned broker that joined again has the same keys and another join token, or another identity of the gateway that it
// joined. The short code its host printed this time gets it a new pin; nothing else does.
func TestVerifyABrokerThatJoinedAgain(t *testing.T) {
	b, other := newBroker(t), newBroker(t)
	first := b.target()
	pin := Pin{Broker: first.Broker, IdentityPub: first.IdentityPub, SealingPub: first.SealingPub, JoinTokenID: first.JoinTokenId, JoinGID: first.JoinGid}
	code := func(tg api.SealTarget, gid []byte) string {
		s, _ := sas.Derive(mustB64(tg.IdentityPub), mustB64(tg.SealingPub), gid, tg.JoinTokenId)
		return s
	}
	again := first
	again.JoinTokenId = "join_y"
	var rec sealed
	f := funcs(&rec)
	if _, err := f.Verify(again, pinnedA, "con_c", "", &pin); !errors.Is(err, ErrJoinedAgain) {
		t.Errorf("without a code: %v", err)
	}
	if _, err := f.Verify(again, pinnedA, "con_c", code(first, gidA), &pin); err == nil || errors.Is(err, ErrJoinedAgain) {
		t.Errorf("with the code of the first join: %v", err)
	}
	if v, err := f.Verify(again, pinnedA, "con_c", code(again, gidA), &pin); err != nil || v.Pin().JoinTokenID != "join_y" {
		t.Errorf("with the new code: %+v %v", v, err)
	}
	moved := again
	moved.JoinGid = b64.EncodeToString(gidB)
	if v, err := f.Verify(moved, rotatedToB(t), "con_c", code(moved, gidB), &pin); err != nil || v.Pin().JoinGID != moved.JoinGid {
		t.Errorf("under the gateway's new identity: %+v %v", v, err)
	}
	// Other keys are never a broker that joined again, whatever code comes with them.
	resigned := (broker{id: b.id, sealing: other.sealing}).target()
	resigned.JoinTokenId = "join_y"
	if _, err := f.Verify(resigned, pinnedA, "con_c", code(resigned, gidA), &pin); err == nil || errors.Is(err, ErrJoinedAgain) {
		t.Errorf("another sealing key: %v", err)
	}
}

func TestVerifyBroker(t *testing.T) {
	b, other := newBroker(t), newBroker(t)
	tg := b.target()
	listed := api.Broker{Id: tg.Broker, IdentityPub: tg.IdentityPub, SealingPub: tg.SealingPub, SealingPubSig: tg.SealingPubSig,
		JoinTokenId: tg.JoinTokenId, JoinGid: tg.JoinGid, Sas: "whatever the gateway says"}
	want, _ := sas.Derive(mustB64(tg.IdentityPub), mustB64(tg.SealingPub), gidA, tg.JoinTokenId)
	v, err := Default.VerifyBroker(listed, pinnedA, strings.ToLower(want))
	if err != nil || v.Broker != tg.Broker || v.SAS != want || v.Connection != "" {
		t.Fatalf("verify %+v %v", v, err)
	}
	// Its pin then verifies a seal target to the same broker.
	p := v.Pin()
	if _, err := Default.Verify(tg, pinnedA, "con_c", "", &p); err != nil {
		t.Fatalf("pin: %v", err)
	}
	if _, err := Default.VerifyBroker(listed, rotatedToB(t), want); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	ot := other.target()
	for name, c := range map[string]struct {
		b   func(api.Broker) api.Broker
		gw  Gateway
		sas string
	}{
		"no string":         {func(x api.Broker) api.Broker { return x }, pinnedA, ""},
		"wrong string":      {func(x api.Broker) api.Broker { return x }, pinnedA, "AAAAA-BBBBB-CCCCC-DDDDD"},
		"gateway's string":  {func(x api.Broker) api.Broker { return x }, pinnedA, listed.Sas},
		"another id":        {func(x api.Broker) api.Broker { x.Id = ot.Broker; return x }, pinnedA, want},
		"another sealing":   {func(x api.Broker) api.Broker { x.SealingPub = ot.SealingPub; return x }, pinnedA, want},
		"another gateway":   {func(x api.Broker) api.Broker { x.JoinGid = b64.EncodeToString(gidX); return x }, pinnedA, want},
		"no join token":     {func(x api.Broker) api.Broker { x.JoinTokenId = ""; return x }, pinnedA, want},
		"nothing pinned":    {func(x api.Broker) api.Broker { return x }, Gateway{}, want},
		"another join id":   {func(x api.Broker) api.Broker { x.JoinTokenId = "join_y"; return x }, pinnedA, want},
		"malformed keys":    {func(x api.Broker) api.Broker { x.IdentityPub = "!"; return x }, pinnedA, want},
		"malformed join id": {func(x api.Broker) api.Broker { x.JoinGid = "AA"; return x }, pinnedA, want},
	} {
		if _, err := Default.VerifyBroker(c.b(listed), c.gw, c.sas); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}
