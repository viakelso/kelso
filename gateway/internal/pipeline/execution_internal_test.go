package pipeline

import (
	"encoding/hex"
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// An entry's receipt is its last grant's own: absent when that request's receipt never came, so reconcile doesn't
// read an earlier request's receipt as the last grant's. receipts lists every receipt received, in grant order.
func TestExecutionReceiptIsTheLastGrants(t *testing.T) {
	g := [][]byte{{1}, {2}, {3}}
	h := func(b byte) []byte { return []byte{b, b} }
	x := hex.EncodeToString
	for name, tc := range map[string]struct {
		receipts [][]byte
		receipt  any
		list     []string
	}{
		"every one":       {[][]byte{h(1), h(2), h(3)}, x(h(3)), []string{x(h(1)), x(h(2)), x(h(3))}},
		"the last lost":   {[][]byte{h(1), h(2), nil}, nil, []string{x(h(1)), x(h(2))}},
		"only an earlier": {[][]byte{h(1), nil, nil}, nil, []string{x(h(1))}},
		"only the last":   {[][]byte{nil, nil, h(3)}, x(h(3)), nil},
		"none":            {nil, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := map[string]any{}
			(&run{}).addExecution(f, core.RunResult{Grants: g, Receipts: tc.receipts, Broker: "brk_x"})
			if f["receipt"] != tc.receipt {
				t.Fatalf("receipt %v, want %v", f["receipt"], tc.receipt)
			}
			list, _ := f["receipts"].([]string)
			if !slices.Equal(list, tc.list) {
				t.Fatalf("receipts %v, want %v", list, tc.list)
			}
			if f["grant"] != x(g[2]) {
				t.Fatalf("grant %v", f["grant"])
			}
		})
	}
}

// A mail run's entry says whether the server answered its last verb, and how the last grant ended when it didn't,
// whatever the call's status (tlog CallEntry.Calls).
func TestAddLast(t *testing.T) {
	for name, tc := range map[string]struct {
		res  core.RunResult
		want map[string]any
	}{
		"answered":     {core.RunResult{Answered: true}, map[string]any{"answered": true}},
		"refused last": {core.RunResult{Last: "refused"}, map[string]any{"last": "refused"}},
		"http":         {core.RunResult{Status: 200}, map[string]any{}},
	} {
		got := map[string]any{}
		addLast(got, tc.res)
		if len(got) != len(tc.want) || got["answered"] != tc.want["answered"] || got["last"] != tc.want["last"] {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
