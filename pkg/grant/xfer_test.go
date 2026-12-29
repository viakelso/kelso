package grant

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"testing"
	"testing/quick"

	"viakelso.com/kelso/pkg/grant/dcbor"
)

// fileGrant is a valid file-step grant: a read of a download op with xfer and lim.maxb.
func fileGrant() Grant {
	g := sampleGrant()
	g.Act = Action{K: ActionHTTP, Op: "jira.attachment.download@1", Slot: "default", RH: h32("rh"), DH: h32("dh"), Xfer: XferBody}
	g.Cls = Class{Kind: "read", Eff: []Effect{}}
	g.Dec = Decision{Out: "allow", PV: h32("pv"), Rules: []string{}}
	g.Lim = &Limits{MaxB: u64(482113), Redir: u64(1)}
	return g
}

// preFilesAction and preFilesGrant are the grant's Go shape before file support (no xfer): what a broker without file
// support decodes into.
type preFilesAction struct {
	K      string `cbor:"k"`
	Op     string `cbor:"op,omitempty"`
	Slot   string `cbor:"slot,omitempty"`
	RH     []byte `cbor:"rh,omitempty"`
	DH     []byte `cbor:"dh,omitempty"`
	Srv    string `cbor:"srv,omitempty"`
	Tool   string `cbor:"tool,omitempty"`
	TDH    []byte `cbor:"tdh,omitempty"`
	AH     []byte `cbor:"ah,omitempty"`
	Egress string `cbor:"egress,omitempty"`
	Change string `cbor:"change,omitempty"`
	SH     []byte `cbor:"sh,omitempty"`
	Kind   string `cbor:"kind,omitempty"`
}

type preFilesGrant struct {
	V     uint           `cbor:"v"`
	Kid   string         `cbor:"kid"`
	Iss   string         `cbor:"iss"`
	Aud   string         `cbor:"aud"`
	Wsp   string         `cbor:"ten"`
	Gid   []byte         `cbor:"gid"`
	Iat   uint64         `cbor:"iat"`
	Exp   uint64         `cbor:"exp"`
	Call  string         `cbor:"call"`
	Con   string         `cbor:"con"`
	Act   preFilesAction `cbor:"act"`
	Cls   Class          `cbor:"cls"`
	Chain Chain          `cbor:"chain"`
	Dec   Decision       `cbor:"dec"`
	Lim   *Limits        `cbor:"lim,omitempty"`
}

// preFilesDecode is Decode as a broker built before file support runs it: the strict decode into the old shape,
// refused as grant_invalid.
func preFilesDecode(payload []byte) error {
	var g preFilesGrant
	if err := dcbor.Unmarshal(payload, &g); err != nil {
		return refuse(RefusalGrantInvalid, "payload is not a canonical grant", err)
	}
	return nil
}

func TestPreFilesBrokerRefusesXfer(t *testing.T) {
	withXfer, err := Encode(fileGrant())
	if err != nil {
		t.Fatal(err)
	}
	if err := preFilesDecode(withXfer); RefusalCode(err) != RefusalGrantInvalid || err == nil {
		t.Fatalf("a pre-files broker decoded a grant with xfer: %v", err)
	}
	// The same grant without the marker is what pre-files brokers always got, and still decode.
	plain := fileGrant()
	plain.Act.Xfer = ""
	b, err := Encode(plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := preFilesDecode(b); err != nil {
		t.Fatalf("a pre-files broker refused a grant without xfer: %v", err)
	}
	// And a grant without xfer encodes byte for byte as the pre-files shape does (the field is additive).
	var old preFilesGrant
	if err := dcbor.Unmarshal(b, &old); err != nil {
		t.Fatal(err)
	}
	again, err := dcbor.Marshal(old)
	if err != nil || string(again) != string(b) {
		t.Fatalf("encoding without xfer changed: %v", err)
	}
}

func TestXferValidate(t *testing.T) {
	if _, err := Encode(fileGrant()); err != nil {
		t.Fatalf("file grant refused: %v", err)
	}
	j := fileGrant()
	j.Act.Xfer = XferJSONBase64
	if _, err := Encode(j); err != nil {
		t.Fatalf("json_base64 refused: %v", err)
	}
	for name, m := range map[string]func(*Grant){
		"unknown kind": func(g *Grant) { g.Act.Xfer = "stream" },
		"upper case":   func(g *Grant) { g.Act.Xfer = "BODY" },
		"on mcp": func(g *Grant) {
			g.Act = Action{K: ActionMCP, Srv: "s", Tool: "t", TDH: h32("t"), AH: h32("a"), Egress: "read", Xfer: XferBody}
		},
		"on credential":           func(g *Grant) { g.Act = Action{K: ActionCredential, Op: "check", Xfer: XferBody} },
		"on stream":               func(g *Grant) { g.Act = Action{K: ActionStream, Op: "start", Kind: "k", Xfer: XferBody} },
		"maxb above the file cap": func(g *Grant) { g.Lim.MaxB = u64(MaxFileBytes + 1) },
		"redir above the hops":    func(g *Grant) { g.Lim.Redir = u64(MaxFileHops + 1) },
	} {
		g := fileGrant()
		m(&g)
		if _, err := Encode(g); RefusalCode(err) != RefusalGrantInvalid || err == nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Decoding refuses an unknown kind too, so a broker never acts on one.
	g := fileGrant()
	b, _ := dcbor.Marshal(g)
	if _, err := Decode(b); err != nil {
		t.Fatal(err)
	}
	g.Act.Xfer = "raw"
	b, _ = dcbor.Marshal(g)
	if _, err := Decode(b); RefusalCode(err) != RefusalGrantInvalid {
		t.Fatalf("Decode accepted an unknown xfer: %v", err)
	}
}

func TestCheckXfer(t *testing.T) {
	noMax := fileGrant()
	noMax.Lim = &Limits{Redir: u64(1)}
	noLim := fileGrant()
	noLim.Lim = nil
	plain := fileGrant()
	plain.Act.Xfer = ""
	for _, c := range []struct {
		name      string
		g         Grant
		fileRoute bool
		ok        bool
	}{
		{"file step", fileGrant(), true, true},
		{"plain read", plain, false, true},
		{"xfer on an ordinary route", fileGrant(), false, false},
		{"file route without xfer", plain, true, false},
		{"no maxb", noMax, true, false},
		{"no limits", noLim, true, false},
	} {
		err := CheckXfer(c.g, c.fileRoute)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil && RefusalCode(err) != RefusalXferMismatch {
			t.Errorf("%s: code %s", c.name, RefusalCode(err))
		}
	}
}

func TestFileLimits(t *testing.T) {
	if m, r, ok := FileLimits(fileGrant()); !ok || m != 482113 || r != 1 {
		t.Fatalf("FileLimits = %d %d %v", m, r, ok)
	}
	g := fileGrant()
	g.Lim.Redir = nil
	if _, r, ok := FileLimits(g); !ok || r != 0 {
		t.Fatalf("absent redir is %d", r)
	}
	g.Act.Xfer = ""
	if _, _, ok := FileLimits(g); ok {
		t.Fatal("FileLimits of a non-file grant")
	}
}

func TestEncodedCap(t *testing.T) {
	for _, c := range []struct{ in, want uint64 }{
		{0, 4096}, {1, 4100}, {2, 4100}, {3, 4100}, {4, 4104}, {DefaultFileBytes, 34956632}, {MaxFileBytes, 139814232},
		{math.MaxUint64, math.MaxUint64},
	} {
		if got := EncodedCap(c.in); got != c.want {
			t.Errorf("EncodedCap(%d) = %d, want %d", c.in, got, c.want)
		}
	}
	// Property: the cap holds the standard base64 of maxb bytes plus 4 KiB, and is monotonic.
	if err := quick.Check(func(n uint32) bool {
		m := uint64(n)
		enc := (m + 2) / 3 * 4
		return EncodedCap(m) == enc+4096 && EncodedCap(m+1) >= EncodedCap(m)
	}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestCheckFilePeerAndSignedXfer(t *testing.T) {
	s := signerFor("a")
	file, err := Sign(ctx, s, fileGrant())
	if err != nil {
		t.Fatal(err)
	}
	plainG := fileGrant()
	plainG.Act.Xfer = ""
	plain, err := Sign(ctx, s, plainG)
	if err != nil {
		t.Fatal(err)
	}
	if x, err := SignedXfer(file); err != nil || x != XferBody {
		t.Fatalf("SignedXfer = %q, %v", x, err)
	}
	if x, err := SignedXfer(plain); err != nil || x != "" {
		t.Fatalf("SignedXfer(plain) = %q, %v", x, err)
	}
	if _, err := SignedXfer([]byte{0xa0}); err == nil {
		t.Fatal("SignedXfer of garbage")
	}
	for _, c := range []struct {
		g    Grant
		fp   uint32
		want bool
	}{
		{fileGrant(), 0, false}, {fileGrant(), 1, true}, {fileGrant(), 2, true}, {plainG, 0, true}, {plainG, 1, true},
	} {
		if err := CheckFilePeer(c.g, c.fp); (err == nil) != c.want {
			t.Errorf("CheckFilePeer(xfer=%q, %d) = %v", c.g.Act.Xfer, c.fp, err)
		}
	}
	// Verify keeps the marker for the broker.
	g, err := Verify(file, keysetFor(1, s))
	if err != nil || g.Act.Xfer != XferBody {
		t.Fatalf("Verify: %v %q", err, g.Act.Xfer)
	}
}

func TestFileRefusalCodesDistinct(t *testing.T) {
	codes := []string{RefusalXferMismatch, RefusalRedirectRefused, RefusalRedirectLimit, RefusalStalled,
		RefusalSecretInFile, RefusalCanceled, RefusalGrantInvalid, RefusalCeilingDenied, RefusalFenceViolation,
		RefusalResponseTooLarge, RefusalRouteMismatch, RefusalUpstreamError}
	seen := map[string]bool{}
	for _, c := range codes {
		if seen[c] {
			t.Errorf("duplicate code %s", c)
		}
		seen[c] = true
	}
	if !errors.Is(refuse(RefusalStalled, "", nil), &Error{Code: RefusalStalled}) {
		t.Fatal("errors.Is on a file code")
	}
}

// TestPreFilesGolden anchors the hand-written pre-files shapes (preFilesGrant, preFilesReceipt) to payloads the
// pre-files code encoded (testdata/prefiles_golden.json): each shape decodes its golden payload strictly and
// re-encodes it byte for byte, so the "old broker refuses xfer" and "old verifier rejects v3" tests run against
// the real old shapes, and today's code still encodes the same grant and receipts byte for byte.
func TestPreFilesGolden(t *testing.T) {
	raw, err := os.ReadFile("testdata/prefiles_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden map[string]string
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	bytesOf := func(k string) []byte {
		b, err := hex.DecodeString(golden[k])
		if err != nil || len(b) == 0 {
			t.Fatalf("golden %s: %v", k, err)
		}
		return b
	}
	roundTrip := func(name string, b []byte, into any) {
		if err := dcbor.Unmarshal(b, into); err != nil {
			t.Fatalf("%s: the pre-files shape doesn't decode the pre-files payload: %v", name, err)
		}
		again, err := dcbor.Marshal(into)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("%s: the pre-files shape re-encodes differently: %v", name, err)
		}
	}
	roundTrip("grant", bytesOf("grant"), &preFilesGrant{})
	roundTrip("receipt1", bytesOf("receipt1"), &preFilesReceipt{})
	roundTrip("receipt2", bytesOf("receipt2"), &preFilesReceipt{})

	if now, err := Encode(sampleGrant()); err != nil || !bytes.Equal(now, bytesOf("grant")) {
		t.Fatalf("a grant without xfer no longer encodes as before file support: %v", err)
	}
	r2 := sampleReceipt()
	r2.V, r2.Op, r2.Con = ReceiptV2, "github.issue.get@1", "con_github"
	for k, r := range map[string]Receipt{"receipt1": sampleReceipt(), "receipt2": r2} {
		if now, err := dcbor.Marshal(r); err != nil || !bytes.Equal(now, bytesOf(k)) {
			t.Fatalf("%s no longer encodes as before file support: %v", k, err)
		}
	}
}
