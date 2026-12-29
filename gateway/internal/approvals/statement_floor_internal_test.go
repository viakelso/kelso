package approvals

import (
	"bytes"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// A floor action's statement says so (ADR-0027 §7), so offline verification takes floor-ness from what the person
// confirmed, not from the log entry; and a signed statement whose floor differs from the approval doesn't match it.
func TestStatementCarriesFloor(t *testing.T) {
	h := bytes.Repeat([]byte{7}, 32)
	rec := record{row: store.Approval{WorkspaceID: "wsp_1", ID: "apr_1", ConnectionID: ptr("con_1"), Op: "github.repo.delete@1",
		RequesterRoot: "usr_1", ChainHash: h, Dh: h, N: 1}, bind: map[string]string{}}
	now := time.Unix(1_760_000_000, 0)
	for _, floor := range []bool{false, true} {
		rec.ctx.Floor = floor
		st, err := statementFor(rec, core.BrokerID("brk_1"), now, now.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if st.Floor != floor || !matches(st, rec) {
			t.Fatalf("floor %v: statement floor %v, matches %v", floor, st.Floor, matches(st, rec))
		}
		other := rec
		other.ctx.Floor = !floor
		if matches(st, other) {
			t.Fatalf("floor %v: a statement with another floor matches", floor)
		}
	}
}

// The approval.decided entry of a floor action records floor as its statement does; a deny records none.
func TestDecidedEntryRecordsFloor(t *testing.T) {
	rec := record{row: store.Approval{WorkspaceID: "wsp_1", ID: "apr_1"}}
	for _, floor := range []bool{false, true} {
		rec.ctx.Floor = floor
		e := decidedEntry(rec, "usr_1", VerdictApprove, []byte{0xa0}, []byte{0xa0}, []byte{1}, time.Unix(1, 0))
		if got, _ := e.Fields["floor"].(bool); got != floor {
			t.Fatalf("floor %v: entry has %v", floor, e.Fields["floor"])
		}
	}
	if _, ok := decidedEntry(rec, "usr_1", VerdictDeny, nil, nil, nil, time.Unix(1, 0)).Fields["floor"]; ok {
		t.Fatal("a deny records floor")
	}
}

func ptr(s string) *string { return &s }
