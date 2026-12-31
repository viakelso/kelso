package tunnel

import (
	"bytes"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// TestResultFramesKeepEveryFrameWithinTheTunnelLimit: an MCP answer of several MB (a vendor's tool listing) travels
// in ExecBody chunks behind a result announcing its size, so no frame exceeds MaxFrame; a small one stays inline;
// to a gateway that doesn't take chunked MCP answers, the large one fails alone (response_too_large) and nothing
// oversized is sent: the call ran, so its outcome is unknown (never REFUSED beside an ok receipt).
func TestResultFramesKeepEveryFrameWithinTheTunnelLimit(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 3<<20)
	res := func(b []byte) verify.Result {
		return verify.Result{Frame: &brokerv1.ExecResult{Status: brokerv1.ExecResult_OK, Receipt: []byte("receipt"),
			Mcp: &brokerv1.McpResult{Result: b}}}
	}
	check := func(fs []*brokerv1.BrokerFrame) {
		t.Helper()
		for _, f := range fs {
			if proto.Size(f) > MaxFrame {
				t.Fatalf("a frame of %d bytes", proto.Size(f))
			}
		}
	}

	fs := resultFrames("e1", res(big), true, tunnelwire.DefaultMaxResponse)
	check(fs)
	r := fs[0].GetResult()
	if r.GetStatus() != brokerv1.ExecResult_OK || r.GetMcp().GetResultSize() != uint64(len(big)) || len(r.GetMcp().GetResult()) != 0 ||
		string(r.GetReceipt()) != "receipt" {
		t.Fatalf("result %v", r)
	}
	var got []byte
	for i, f := range fs[1:] {
		b := f.GetBody()
		if b.GetSeq() != uint32(i) || b.GetLast() != (i == len(fs)-2) {
			t.Fatalf("chunk %d: seq %d last %v", i, b.GetSeq(), b.GetLast())
		}
		got = append(got, b.GetData()...)
	}
	if !bytes.Equal(got, big) {
		t.Fatalf("reassembled %d bytes", len(got))
	}

	fs = resultFrames("e2", res([]byte(`{"tools":[]}`)), true, tunnelwire.DefaultMaxResponse)
	if len(fs) != 1 || string(fs[0].GetResult().GetMcp().GetResult()) != `{"tools":[]}` {
		t.Fatalf("small answer: %v", fs)
	}

	fs = resultFrames("e3", res(big), false, tunnelwire.DefaultMaxResponse)
	check(fs)
	if len(fs) != 1 || fs[0].GetResult().GetStatus() != brokerv1.ExecResult_UNKNOWN_OUTCOME ||
		fs[0].GetResult().GetRefusal() != grant.RefusalResponseTooLarge || fs[0].GetResult().GetExecId() != "e3" ||
		string(fs[0].GetResult().GetReceipt()) != "receipt" {
		t.Fatalf("to an older gateway: %v", fs)
	}
}

// An answer that is too large to be sent leaves its receipt and what opens it, or neither: the broker keeps no opening, so
// one that is lost here is lost for good.
func TestTooLargeAnswerKeepsTheOpening(t *testing.T) {
	answer := func(receipt int) *brokerv1.ExecResult {
		return &brokerv1.ExecResult{Status: brokerv1.ExecResult_OK, Receipt: bytes.Repeat([]byte("r"), receipt),
			ReceiptOpening: &brokerv1.ReceiptOpening{Salt: []byte("salt"), Acct: "acct_1"}}
	}
	inline := answer(9)
	inline.Mcp = &brokerv1.McpResult{Result: make([]byte, MaxFrame+1)}
	header := answer(9)
	header.Http = &brokerv1.HttpResponse{Status: 200, Headers: []*brokerv1.Header{{Name: "x-long", Value: strings.Repeat("h", MaxFrame)}}}
	for name, tc := range map[string]struct {
		res  verify.Result
		kept bool
	}{
		"a body over the gateway's size": {verify.Result{Frame: answer(9), Body: make([]byte, 11)}, true},
		"a result over the frame's size": {verify.Result{Frame: inline}, true},
		"a header over the frame's size": {verify.Result{Frame: header}, true},
		"a receipt over the frame's":     {verify.Result{Frame: answer(MaxFrame)}, false},
	} {
		fs := resultFrames("e", tc.res, false, 10)
		r := fs[0].GetResult()
		if len(fs) != 1 || r.GetRefusal() != grant.RefusalResponseTooLarge || proto.Size(fs[0]) > MaxFrame {
			t.Fatalf("%s: %d frames, %v", name, len(fs), r.GetRefusal())
		}
		if (len(r.GetReceipt()) > 0) != tc.kept || (r.GetReceiptOpening().GetAcct() == "acct_1") != tc.kept {
			t.Errorf("%s: receipt of %d bytes, opening %v", name, len(r.GetReceipt()), r.GetReceiptOpening())
		}
	}
}
