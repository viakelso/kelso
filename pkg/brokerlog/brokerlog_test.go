package brokerlog_test

import (
	"errors"
	"testing"

	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/brokerlog/brokerlogtest"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

func TestVerifyReceipts(t *testing.T) {
	b := brokerlogtest.New(t)
	g1, g2 := brokerlogtest.Grant(), brokerlogtest.Grant()
	b.Receipt(g1, "ok", 1000)
	b.Tally("grant_expired", 3, 2000)
	b.Receipt(g2, "refused", 3000)
	ex, pub, err := brokerlog.DecodeExport(b.Bytes(), b.ID)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := brokerlog.VerifyReceipts(ex, pub)
	if err != nil || len(rs.Receipts) != 2 || rs.Tallied != 3 || !rs.Complete || rs.First != 1000 || rs.Last != 3000 ||
		rs.Receipts[1].Out != "refused" || rs.Broker != b.ID {
		t.Fatalf("%+v %v", rs, err)
	}

	// Another broker's key, a missing key, a reordered or dropped entry.
	other := brokerlogtest.New(t)
	if _, _, err := brokerlog.DecodeExport(b.Bytes(), other.ID); !errors.Is(err, brokerlog.ErrOtherBroker) {
		t.Fatalf("other broker: %v", err)
	}
	if _, err := brokerlog.VerifyReceipts(ex, other.Pub); !errors.Is(err, brokerlog.ErrChainBroken) {
		t.Fatalf("verified with another key: %v", err)
	}
	nokey := ex
	nokey.Pub = nil
	enc, _ := dcbor.Marshal(nokey)
	if _, _, err := brokerlog.DecodeExport(enc, ""); !errors.Is(err, brokerlog.ErrExportFormat) {
		t.Fatalf("no key: %v", err)
	}
	swapped := ex
	swapped.Entries = [][]byte{ex.Entries[1], ex.Entries[0], ex.Entries[2]}
	if _, err := brokerlog.VerifyReceipts(swapped, pub); !errors.Is(err, brokerlog.ErrChainBroken) {
		t.Fatalf("reordered: %v", err)
	}
	dropped := ex
	dropped.Entries = [][]byte{ex.Entries[0], ex.Entries[2]}
	if _, err := brokerlog.VerifyReceipts(dropped, pub); !errors.Is(err, brokerlog.ErrChainBroken) {
		t.Fatalf("dropped: %v", err)
	}
	// A file that isn't an export is a format problem, not a broken chain.
	if _, _, err := brokerlog.DecodeExport([]byte{0xff, 0x00}, ""); !errors.Is(err, brokerlog.ErrExportFormat) ||
		errors.Is(err, brokerlog.ErrChainBroken) {
		t.Fatalf("garbage: %v", err)
	}
	if _, _, err := brokerlog.DecodeExport(b.Bytes()[:len(b.Bytes())-3], ""); !errors.Is(err, brokerlog.ErrExportFormat) {
		t.Fatalf("cut short: %v", err)
	}
}

// A full export decodes and verifies whatever its length: more entries than a single signed format's array bound
// and more bytes than its input bound (an export of every receipt can reach 40 MB).
func TestVerifyLargeExport(t *testing.T) {
	b := brokerlogtest.New(t)
	const n = 6000
	for i := range n {
		b.Receipt(brokerlogtest.Grant(), "ok", uint64(1000+i))
	}
	enc := b.Bytes()
	if len(enc) <= dcbor.MaxInput {
		t.Fatalf("the export is %d bytes, want more than %d", len(enc), dcbor.MaxInput)
	}
	ex, pub, err := brokerlog.DecodeExport(enc, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := brokerlog.VerifyReceipts(ex, pub)
	if err != nil || len(rs.Receipts) != n {
		t.Fatalf("%d receipts, %v", len(rs.Receipts), err)
	}
}
