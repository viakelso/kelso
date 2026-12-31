package grant

import (
	"bytes"
	"crypto/ed25519"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

func sampleOpening() ReceiptOpening {
	return ReceiptOpening{Salt: bytes.Repeat([]byte{5}, ReceiptSaltSize), RH: h32("rh"), RespD: h32("respd"), Acct: "acct_1"}
}

func sampleFileOpening() ReceiptOpening {
	o := sampleOpening()
	o.Acct, o.Hosts = "", []string{"api.example.atlassian.net", "media.example"}
	return o
}

func mustCommit(o ReceiptOpening) []byte {
	c, err := o.Commitment()
	if err != nil {
		panic(err)
	}
	return c
}

// sampleReceiptV4 is a call's receipt with a commitment, sampleFileV4 a file step's, samplePollV4 a poll's without one.
func sampleReceiptV4() Receipt {
	r := sampleReceipt()
	r.V, r.Op, r.Con = ReceiptV4, "github.issue.get@1", "con_01"
	r.RH, r.RespD, r.Acct, r.C = nil, nil, "", mustCommit(sampleOpening())
	return r
}

func sampleFileV4() Receipt {
	r := sampleReceiptV4()
	r.Aid, r.File, r.C = "", true, mustCommit(sampleFileOpening())
	return r
}

func samplePollV4() Receipt {
	r := sampleReceiptV4()
	r.Aid, r.C, r.Call, r.Src, r.Empty = "", nil, ReceiptCallPoll, "src_01", true
	return r
}

func TestReceiptV4(t *testing.T) {
	brk := brokerSigner()
	pub := brk.Priv.Public().(ed25519.PublicKey)
	withPages, named := samplePollV4(), sampleReceiptV4()
	withPages.Empty, named.Consumer = false, ConsumerPrograms
	for name, r := range map[string]Receipt{"call": sampleReceiptV4(), "file": sampleFileV4(), "poll": samplePollV4(), "poll with pages": withPages, "consumer": named} {
		b, err := SignReceipt(ctx, brk, r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got, err := VerifyReceipt(b, pub); err != nil || got.V != ReceiptV4 || got.File != r.File || got.Empty != r.Empty || got.Consumer != r.Consumer || !bytes.Equal(got.C, r.C) {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
	}
	// Nothing the commitment stands for may be signed in the open, and each kind of receipt says what it must. Every
	// case is signed as a broker could, so the reader refuses it and not only SignReceipt.
	for name, c := range map[string]struct {
		r   Receipt
		mod func(*Receipt)
	}{
		"rh in the open":        {sampleReceiptV4(), func(r *Receipt) { r.RH = h32("rh") }},
		"respd in the open":     {sampleReceiptV4(), func(r *Receipt) { r.RespD = h32("respd") }},
		"account in the open":   {sampleReceiptV4(), func(r *Receipt) { r.Acct = "acct_1" }},
		"hosts in the open":     {sampleFileV4(), func(r *Receipt) { r.Hosts = []string{"media.example"} }},
		"no commitment":         {sampleReceiptV4(), func(r *Receipt) { r.C = nil }},
		"short commitment":      {sampleReceiptV4(), func(r *Receipt) { r.C = r.C[:16] }},
		"no op":                 {sampleReceiptV4(), func(r *Receipt) { r.Op = "" }},
		"no connection":         {sampleReceiptV4(), func(r *Receipt) { r.Con = "" }},
		"a call that is empty":  {sampleReceiptV4(), func(r *Receipt) { r.Empty = true }},
		"file with out unknown": {sampleFileV4(), func(r *Receipt) { r.Out = "unknown" }},
		"poll with commitment":  {samplePollV4(), func(r *Receipt) { r.C = h32("c") }},
		"poll of a file":        {samplePollV4(), func(r *Receipt) { r.File = true }},
		"poll without source":   {samplePollV4(), func(r *Receipt) { r.Src = "" }},
		"poll with an approval": {samplePollV4(), func(r *Receipt) { r.Aid = "apr_1" }},
		"poll with a consumer":  {samplePollV4(), func(r *Receipt) { r.Consumer = ConsumerKelso }},
		"another consumer":      {sampleReceiptV4(), func(r *Receipt) { r.Consumer = "somebody" }},
		"short grant id":        {sampleReceiptV4(), func(r *Receipt) { r.Gid = r.Gid[:8] }},
		"v2 with a commitment":  {sampleReceipt(), func(r *Receipt) { r.V, r.Op, r.Con, r.C = ReceiptV2, "github.issue.get@1", "con_01", h32("c") }},
		"v2 without hashes": {sampleReceipt(), func(r *Receipt) {
			r.V, r.Op, r.Con, r.RH, r.RespD = ReceiptV2, "github.issue.get@1", "con_01", nil, nil
		}},
		"v2 with a consumer": {sampleReceipt(), func(r *Receipt) {
			r.V, r.Op, r.Con, r.Consumer = ReceiptV2, "github.issue.get@1", "con_01", ConsumerKelso
		}},
		"v3 that says file": {sampleReceiptV3(), func(r *Receipt) { r.File = true }},
	} {
		c.mod(&c.r)
		payload, err := dcbor.Marshal(c.r)
		if err != nil {
			t.Fatal(err)
		}
		b, err := cose.Sign(ctx, brk, ReceiptContentType, payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyReceipt(b, pub); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReceiptOpening(t *testing.T) {
	if err := sampleOpening().Opens(sampleReceiptV4()); err != nil {
		t.Fatal(err)
	}
	if err := sampleFileOpening().Opens(sampleFileV4()); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*ReceiptOpening, *Receipt){
		"another salt":      func(o *ReceiptOpening, _ *Receipt) { o.Salt = bytes.Repeat([]byte{6}, ReceiptSaltSize) },
		"short salt":        func(o *ReceiptOpening, _ *Receipt) { o.Salt = o.Salt[:8] },
		"another request":   func(o *ReceiptOpening, _ *Receipt) { o.RH = h32("x") },
		"another answer":    func(o *ReceiptOpening, _ *Receipt) { o.RespD = h32("x") },
		"an account added":  func(o *ReceiptOpening, _ *Receipt) { o.Acct = "acct_2" },
		"a host hidden":     func(o *ReceiptOpening, _ *Receipt) { o.Hosts = o.Hosts[:1] },
		"hosts reordered":   func(o *ReceiptOpening, _ *Receipt) { slices.Reverse(o.Hosts) },
		"not a file step's": func(_ *ReceiptOpening, r *Receipt) { r.File = false },
		"no hosts, though a file step": func(o *ReceiptOpening, r *Receipt) {
			o.Hosts = nil
			r.C = mustCommit(*o)
		},
		"an older receipt": func(_ *ReceiptOpening, r *Receipt) { r.V = ReceiptV3 },
	} {
		o, r := sampleFileOpening(), sampleFileV4()
		mod(&o, &r)
		if o.Opens(r) == nil {
			t.Errorf("%s: opened", name)
		}
	}
	for name, acct := range map[string]string{"too long": strings.Repeat("a", MaxAccountID+1), "a line break": "a\nb", "a C1 control": "a\u0085b",
		"not UTF-8": "a\xff"} {
		o := sampleOpening()
		o.Acct = acct
		if _, err := o.Commitment(); err == nil {
			t.Errorf("committed to an account id: %s", name)
		}
		// Such an account must not cost a request its receipt.
		r := sampleReceipt()
		r.V, r.Op, r.Con, r.Acct = ReceiptV2, "github.issue.get@1", "con_01", acct
		if got, o, err := r.Seal(sampleOpening().Salt); err != nil || o.Acct != "" || o.Opens(got) != nil {
			t.Errorf("sealed with an account id: %s: %+v %v", name, o, err)
		}
	}
	longest := sampleOpening()
	longest.Acct = strings.Repeat("a", MaxAccountID)
	if _, err := longest.Commitment(); err != nil {
		t.Error("the longest account id is refused")
	}
	bad := sampleFileOpening()
	bad.Hosts = []string{"media.example/path"}
	if _, err := bad.Commitment(); err == nil {
		t.Error("committed to a host with a path")
	}
	bad.Hosts = slices.Repeat([]string{"media.example"}, MaxReceiptHosts+1)
	if _, err := bad.Commitment(); err == nil {
		t.Error("committed to more hops than a file step has")
	}
}

// A receipt sealed as version 4 says in the open only what version 4 may, and its opening gives back the rest. The opening of
// another receipt, or a receipt that isn't one, doesn't pass.
func TestSeal(t *testing.T) {
	brk := brokerSigner()
	salt := bytes.Repeat([]byte{7}, ReceiptSaltSize)
	call := sampleReceipt()
	call.V, call.Op, call.Con, call.Consumer = ReceiptV2, "github.issue.get@1", "con_01", ConsumerKelso
	poll := call
	poll.Call, poll.Src, poll.Aid, poll.Empty = ReceiptCallPoll, "src_01", "", true
	for name, r := range map[string]Receipt{"call": call, "file": sampleReceiptV3(), "poll": poll} {
		sealed, o, err := r.Seal(salt)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, err := SignReceipt(ctx, brk, sealed)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "poll" {
			if o != nil || !sealed.Empty || sealed.Consumer != "" {
				t.Errorf("poll: %+v %+v", sealed, o)
			}
			continue
		}
		if o == nil || !bytes.Equal(o.RH, r.RH) || !bytes.Equal(o.RespD, r.RespD) || o.Acct != r.Acct || !slices.Equal(o.Hosts, r.Hosts) ||
			sealed.File != (name == "file") || sealed.Consumer != r.Consumer || sealed.Aid != r.Aid {
			t.Fatalf("%s: %+v %+v", name, sealed, o)
		}
		if err := o.OpensSigned(b); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		other := *o
		other.RespD = h32("x")
		if other.OpensSigned(b) == nil || o.OpensSigned([]byte("receipt")) == nil || o.OpensSigned(make([]byte, MaxReceiptBytes+1)) == nil {
			t.Errorf("%s: opened", name)
		}
	}
	if _, _, err := call.Seal(salt[:8]); err == nil {
		t.Error("sealed under a short salt")
	}
}
