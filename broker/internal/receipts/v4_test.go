package receipts_test

import (
	"bytes"
	"context"
	"testing"

	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/pkg/grant"
)

// Which version a receipt gets is decided by what the gateway of the present session reads. A gateway that reads version 4
// gets one with the opening beside it; any other, and the time before the first session, versions 2 and 3, which must have
// neither of the members they don't know. The log keeps no opening: whoever has the log alone can't test a guess.
func TestReceiptVersionFollowsTheGateway(t *testing.T) {
	l, pub, _ := setup(t, receipts.Options{})
	ctx := context.Background()
	call := receipts.ForGrant(receipt(1), grant.Grant{Con: "con_a", Act: grant.Action{K: grant.ActionHTTP, Op: "x.get@1", Consumer: grant.ConsumerKelso}})
	call.Acct = "acct_1"
	file := call
	file.Hosts = []string{"api.example.test", "media.example.test"}
	poll := receipt(2)
	poll.V, poll.Call, poll.Op, poll.Con, poll.Src, poll.Empty = grant.ReceiptV2, grant.ReceiptCallPoll, "x.list@1", "con_a", "src_a", true
	bare := receipt(3) // no op and connection: version 1 to any gateway

	for _, reads := range []uint32{0, grant.ReceiptV4, 3, grant.ReceiptV4 + 1} { // 0: before the first session
		if reads > 0 {
			l.SetGatewayReads(reads)
		}
		v4 := reads >= grant.ReceiptV4
		for _, tc := range []struct {
			name string
			r    grant.Receipt
			old  uint
		}{{"call", call, 2}, {"file", file, 3}, {"poll", poll, 2}, {"bare", bare, 1}} {
			appendTo := l.AppendOpened
			if tc.name == "file" {
				appendTo = l.AppendFile
			}
			signed, o, err := appendTo(ctx, tc.r)
			if err != nil {
				t.Fatalf("gateway reads %d, %s: %v", reads, tc.name, err)
			}
			got, err := grant.VerifyReceipt(signed, pub)
			if err != nil {
				t.Fatalf("gateway reads %d, %s: %v", reads, tc.name, err)
			}
			if !v4 || tc.name == "bare" {
				if got.V != tc.old || o != nil || got.Consumer != "" || got.Empty || !bytes.Equal(got.RH, tc.r.RH) {
					t.Errorf("gateway reads %d, %s: %+v %+v", reads, tc.name, got, o)
				}
				continue
			}
			if tc.name == "poll" {
				if got.V != grant.ReceiptV4 || o != nil || !got.Empty {
					t.Errorf("poll: %+v %+v", got, o)
				}
				continue
			}
			if got.V != grant.ReceiptV4 || got.Consumer != grant.ConsumerKelso || o == nil || o.Opens(got) != nil ||
				!bytes.Equal(o.RH, tc.r.RH) || o.Acct != "acct_1" || len(o.Hosts) != len(tc.r.Hosts) {
				t.Errorf("gateway reads %d, %s: %+v %+v", reads, tc.name, got, o)
				continue
			}
			ex, err := l.Export(ctx, 0)
			if err != nil {
				t.Fatal(err)
			}
			last := ex.Entries[len(ex.Entries)-1]
			if !bytes.Contains(last, got.C) || bytes.Contains(last, o.Salt) || bytes.Contains(last, o.RH) {
				t.Errorf("%s: the log holds the opening", tc.name)
			}
		}
	}
	// Two receipts of one request have different commitments, or the log would show that they were the same.
	var c [2][]byte
	for i := range c {
		signed, _, err := l.AppendOpened(ctx, call)
		if err != nil {
			t.Fatal(err)
		}
		r, err := grant.VerifyReceipt(signed, pub)
		if err != nil {
			t.Fatal(err)
		}
		c[i] = r.C
	}
	if bytes.Equal(c[0], c[1]) {
		t.Error("one salt for two receipts")
	}
	if _, _, err := l.Verify(pub); err != nil {
		t.Fatalf("a log with receipts of every version doesn't verify: %v", err)
	}
}
