package core

import (
	"encoding/json"
	"testing"
)

// Whoever compares a login with itself at an earlier time, or keeps a copy of it, notices a change of what it may do on a connection.
func TestAccessKnowsTheRightsOnAConnection(t *testing.T) {
	with := func(may map[string][]string) Principal {
		return Principal{ID: "agt_a", Constraints: Constraints{Connections: []string{"con_a"}, May: may}}
	}
	reads := map[string][]string{"con_a": {"read"}}
	if !SameAccess(with(reads), with(map[string][]string{"con_a": {"read"}})) {
		t.Error("the same rights are different")
	}
	for _, other := range []map[string][]string{nil, {"con_a": {"read", "write"}}, {"con_a": {}}, {"con_b": {"read"}}} {
		if SameAccess(with(reads), with(other)) || SameAccess(with(other), with(reads)) {
			t.Errorf("%v counts as %v", other, reads)
		}
	}
	for _, may := range []map[string][]string{reads, {"con_a": {}}} {
		b, err := json.Marshal(with(may))
		if err != nil {
			t.Fatal(err)
		}
		var back Principal
		if err := json.Unmarshal(b, &back); err != nil || !SameAccess(back, with(may)) || back.Constraints.LeavesOut("con_a", []string{"write"}) != "write" {
			t.Errorf("%s is kept as %+v: %v", b, back.Constraints, err)
		}
	}
}
