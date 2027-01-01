package approvals

import (
	"encoding/json"
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// The connection's account fields stay out of the descriptor's JSON (never in a statement or hash), so the sealed
// input keeps them: the re-decision at claim applies "Send as you" to a call that speaks as a person.
func TestSealedInputKeepsTheActor(t *testing.T) {
	for _, c := range []core.ConnectionRef{
		{ID: "con_1", Connector: "slack", AccountKind: "person", AsPerson: true},
		{ID: "con_1", Connector: "slack", AsPerson: true}, // unknown kind on a connector that tells: a person
		{ID: "con_1", Connector: "slack", AccountKind: "bot"},
		{ID: "con_1", Connector: "github"},
	} {
		b, err := json.Marshal(newSealedInput(json.RawMessage(`{}`), core.Descriptor{Connection: c}))
		if err != nil {
			t.Fatal(err)
		}
		var in sealedInput
		if err := json.Unmarshal(b, &in); err != nil {
			t.Fatal(err)
		}
		if got := in.descriptor().Connection; got.AccountKind != c.AccountKind || got.AsPerson != c.AsPerson {
			t.Fatalf("%+v: restored %+v", c, got)
		}
	}
}

// What is approved keeps the slots that its call can use, through the real sealing.
func TestSealedInputKeepsTheSlots(t *testing.T) {
	for _, slots := range [][]string{nil, {"mcp", "default"}} {
		b, err := json.Marshal(newSealedInput(json.RawMessage(`{}`), core.Descriptor{Slots: slots}))
		if err != nil {
			t.Fatal(err)
		}
		var in sealedInput
		if err := json.Unmarshal(b, &in); err != nil {
			t.Fatal(err)
		}
		if got := in.descriptor().Slots; !slices.Equal(got, slots) {
			t.Errorf("%v: restored %v", slots, got)
		}
	}
}
