package httpapi

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

func TestGenExplanationContent(t *testing.T) {
	ex := core.Explanation{Decision: core.Decision{Outcome: core.OutcomeAllow}, Content: []core.ContentExplanation{
		{Kind: "rule", Name: "bank-mail", Action: "drop", Unit: "item"},
		{Kind: "lock", Action: "drop", Classes: []string{"otp"}},
	}}
	b, err := json.Marshal(genExplanation(ex))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Content []map[string]any `json:"content"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	want := `[{"action":"drop","kind":"rule","name":"bank-mail","unit":"item"},{"action":"drop","classes":["otp"],"kind":"lock"}]`
	if c, _ := json.Marshal(got.Content); string(c) != want {
		t.Fatalf("content %s", c)
	}
	// No content: the field is absent.
	b, _ = json.Marshal(genExplanation(core.Explanation{Decision: core.Decision{Outcome: core.OutcomeAllow}}))
	var raw map[string]json.RawMessage
	_ = json.Unmarshal(b, &raw)
	if _, ok := raw["content"]; ok {
		t.Fatalf("empty content must be omitted: %s", b)
	}
}
