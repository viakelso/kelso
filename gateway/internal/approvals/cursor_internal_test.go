package approvals

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

func TestCursorRoundTrip(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 6, 10, 0, 0, 123456000, time.UTC)
	id := ids.New(ids.PrefixApproval)
	gotT, gotID, err := parseCursor(formatCursor(at, id))
	if err != nil || !gotT.Equal(at) || gotID != id {
		t.Fatalf("round trip: %v %v %v", gotT, gotID, err)
	}
	if first, id, err := parseCursor(""); err != nil || id != "" || !first.Equal(farFuture) {
		t.Fatal("first page")
	}
}

func FuzzParseCursor(f *testing.F) {
	f.Add(formatCursor(time.Unix(0, 0), "apr_aaaaaaaaaaaaaaaaaaaaaaaaaa"))
	f.Add("nonsense")
	f.Add("LTEuYXByXw")
	f.Fuzz(func(t *testing.T, c string) {
		at, id, err := parseCursor(c)
		if err != nil {
			if kelso.CodeOf(err) != problem.CursorInvalid {
				t.Fatalf("code %v", err)
			}
			return
		}
		if c != "" && (ids.Check(ids.PrefixApproval, id) != nil || at.After(farFuture)) {
			t.Fatalf("accepted %q", c)
		}
	})
}

func TestSealAADBindsEveryField(t *testing.T) {
	t.Parallel()
	base := sealAAD("wsp_a", "apr_a", "con_a", "op@1", []byte{1})
	for _, other := range [][]byte{
		sealAAD("wsp_b", "apr_a", "con_a", "op@1", []byte{1}),
		sealAAD("wsp_a", "apr_b", "con_a", "op@1", []byte{1}),
		sealAAD("wsp_a", "apr_a", "con_b", "op@1", []byte{1}),
		sealAAD("wsp_a", "apr_a", "con_a", "op@2", []byte{1}),
		sealAAD("wsp_a", "apr_a", "con_a", "op@1", []byte{2}),
	} {
		if string(other) == string(base) {
			t.Fatal("AAD ignores a field")
		}
	}
}
