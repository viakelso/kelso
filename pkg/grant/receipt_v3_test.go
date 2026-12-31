package grant

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

func sampleReceiptV3() Receipt {
	r := sampleReceipt()
	r.V, r.Op, r.Con, r.Aid = ReceiptV3, "jira.attachment.download@1", "con_jira", ""
	r.St, r.Hosts = 200, []string{"api.example.atlassian.net", "media.example"}
	return r
}

// preFilesReceipt is the receipt's Go shape before file support (no hosts); preFilesVerify is VerifyReceipt as a
// verifier built before file support runs it: the signature, then the strict decode, then the version check of v1 and
// v2 only.
type preFilesReceipt struct {
	V     uint   `cbor:"v"`
	Brk   string `cbor:"brk"`
	Gid   []byte `cbor:"gid"`
	Call  string `cbor:"call"`
	RH    []byte `cbor:"rh"`
	St    uint   `cbor:"st"`
	Out   string `cbor:"out"`
	Ref   string `cbor:"ref,omitempty"`
	Aid   string `cbor:"aid,omitempty"`
	Acct  string `cbor:"acct,omitempty"`
	RespD []byte `cbor:"respd"`
	T0    uint64 `cbor:"t0"`
	T1    uint64 `cbor:"t1"`
	Scrub uint   `cbor:"scrub"`
	Op    string `cbor:"op,omitempty"`
	Con   string `cbor:"con,omitempty"`
	Src   string `cbor:"src,omitempty"`
}

func preFilesVerify(b []byte, pub ed25519.PublicKey) error {
	m, err := cose.Parse(b, ReceiptContentType)
	if err != nil {
		return err
	}
	if err := m.Verify(pub); err != nil {
		return err
	}
	var r preFilesReceipt
	if err := dcbor.Unmarshal(m.Payload, &r); err != nil {
		return err
	}
	if r.V != ReceiptV1 && r.V != ReceiptV2 {
		return errors.New("grant: invalid receipt")
	}
	return nil
}

func TestReceiptV3(t *testing.T) {
	brk := brokerSigner()
	pub := brk.Priv.Public().(ed25519.PublicKey)
	b, err := SignReceipt(ctx, brk, sampleReceiptV3())
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyReceipt(b, pub)
	if err != nil || got.V != ReceiptV3 || strings.Join(got.Hosts, ",") != "api.example.atlassian.net,media.example" {
		t.Fatalf("VerifyReceipt = %+v, %v", got, err)
	}
	// A verifier built before file support rejects it; v1 and v2 still verify there unchanged.
	if err := preFilesVerify(b, pub); err == nil {
		t.Fatal("a pre-files verifier accepted a v3 receipt")
	}
	v2 := sampleReceipt()
	v2.V, v2.Op, v2.Con = ReceiptV2, "github.issue.get@1", "con_01"
	for name, r := range map[string]Receipt{"v1": sampleReceipt(), "v2": v2} {
		b, err := SignReceipt(ctx, brk, r)
		if err != nil {
			t.Fatal(err)
		}
		if err := preFilesVerify(b, pub); err != nil {
			t.Errorf("%s: a pre-files verifier refused it: %v", name, err)
		}
		if _, err := VerifyReceipt(b, pub); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		m, _ := cose.Parse(b, ReceiptContentType)
		if bytes.Contains(m.Payload, []byte("hosts")) {
			t.Errorf("%s encodes hosts", name)
		}
	}
	for name, m := range map[string]func(*Receipt){
		"no hosts":           func(r *Receipt) { r.Hosts = nil },
		"empty hosts":        func(r *Receipt) { r.Hosts = []string{} },
		"too many hosts":     func(r *Receipt) { r.Hosts = []string{"a", "b", "c", "d", "e", "f", "g"} },
		"host with a path":   func(r *Receipt) { r.Hosts = []string{"media.example/obj"} },
		"host with a query":  func(r *Receipt) { r.Hosts = []string{"media.example?sig=1"} },
		"host with userinfo": func(r *Receipt) { r.Hosts = []string{"u@media.example"} },
		"upper case host":    func(r *Receipt) { r.Hosts = []string{"Media.example"} },
		"empty host":         func(r *Receipt) { r.Hosts = []string{""} },
		"no op":              func(r *Receipt) { r.Op = "" },
		"no con":             func(r *Receipt) { r.Con = "" },
		"poll":               func(r *Receipt) { r.Src, r.Call = "src_01", ReceiptCallPoll },
		"unknown outcome":    func(r *Receipt) { r.Out = "unknown" },
		"short rh":           func(r *Receipt) { r.RH = r.RH[:4] },
		"bad outcome":        func(r *Receipt) { r.Out = "partial" },
		"v1 with hosts":      func(r *Receipt) { r.V, r.Op, r.Con = ReceiptV1, "", "" },
		"v2 with hosts":      func(r *Receipt) { r.V = ReceiptV2 },
	} {
		r := sampleReceiptV3()
		m(&r)
		if ValidateReceipt(r) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := sampleReceiptV3()
	ok.Hosts = []string{"[::1]:8443", "files.example:443", "a", "b", "c", "d"}
	if err := ValidateReceipt(ok); err != nil {
		t.Errorf("six hosts with ports: %v", err)
	}
	refused := sampleReceiptV3()
	refused.Out, refused.Ref = "refused", RefusalSecretInFile
	if err := ValidateReceipt(refused); err != nil {
		t.Errorf("refused v3: %v", err)
	}
}

// TestUnknownReceiptVersion: a signed receipt of a version this verifier doesn't know fails with
// ErrUnknownReceiptVersion, which reconcile treats as skip-and-alert.
func TestUnknownReceiptVersion(t *testing.T) {
	brk := brokerSigner()
	pub := brk.Priv.Public().(ed25519.PublicKey)
	type future struct {
		Receipt
		Extra string `cbor:"extra"`
	}
	for _, v := range []uint{0, 5, 99} {
		r := sampleReceiptV3()
		r.V = v
		payload, err := dcbor.Marshal(future{Receipt: r, Extra: "x"})
		if err != nil {
			t.Fatal(err)
		}
		b, err := cose.Sign(ctx, brk, ReceiptContentType, payload)
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifyReceipt(b, pub)
		if !errors.Is(err, ErrUnknownReceiptVersion) {
			t.Errorf("v%d: %v", v, err)
		}
		if err != nil && !strings.Contains(err.Error(), "unknown receipt version") {
			t.Errorf("v%d: message %q", v, err)
		}
		// Unsigned by this broker: the signature fails first, never the version.
		if _, err := VerifyReceipt(b, pubOf(signerFor("a"))); errors.Is(err, ErrUnknownReceiptVersion) {
			t.Errorf("v%d: version reported before the signature", v)
		}
	}
	// A receipt without v is malformed (the strict decode refuses it), never skipped as an unknown version.
	noV, err := dcbor.Marshal(map[string]any{"op": "x", "hosts": []string{"h"}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := cose.Sign(ctx, brk, ReceiptContentType, noV)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReceipt(b, pub); err == nil || errors.Is(err, ErrUnknownReceiptVersion) {
		t.Fatalf("a receipt without v: %v", err)
	}
	for _, v := range []uint64{1, 2, 3, 4} {
		if !KnownReceiptVersion(v) {
			t.Errorf("v%d unknown", v)
		}
	}
}

func FuzzReceiptHostOK(f *testing.F) {
	for _, s := range []string{"media.example", "a/b", "x?y", "[::1]:1", "", "A"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, h string) {
		if ReceiptHostOK(h) && strings.ContainsAny(h, "/?#@ \\%") {
			t.Fatalf("host %q accepted", h)
		}
	})
}

// A payload with a duplicate v is malformed (left to the strict decode), never an unknown version.
func TestReceiptVersionDuplicateV(t *testing.T) {
	dup := []byte{0xa2, 0x61, 'v', 0x03, 0x61, 'v', 0x09} // {"v": 3, "v": 9}
	if err := checkReceiptVersion(dup); err != nil {
		t.Fatalf("a duplicate v read as %v", err)
	}
}
