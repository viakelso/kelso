package mcpclient

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
)

var confirmationBounds = ConfirmationLimits{Bytes: 1 << 20, Questions: 16, Choices: 32}

func confirmationPacket(t *testing.T, schema any, state *string) json.RawMessage {
	t.Helper()
	r := map[string]any{"resultType": "input_required", "inputRequests": map[string]any{"decision": map[string]any{
		"method": "elicitation/create", "params": map[string]any{"mode": "form", "message": "Allow **this**?\nhttps://example.org/details", "requestedSchema": schema}}}}
	if state != nil {
		r["requestState"] = *state
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func buttonSchema() map[string]any {
	return map[string]any{"type": "object", "title": "Service title", "description": "Service explanation", "required": []string{"answer"},
		"properties": map[string]any{"answer": map[string]any{"type": "string", "title": "Which choice?", "description": "Choose explicitly.",
			"enum": []string{"ONCE", "FOREVER", "NO"}, "enumNames": []string{"Only once", "Keep allowing", "No"}}}}
}

// The person sees all the server's text and ordered labels; the wire gets only the corresponding original value.
// A refusal is the protocol action, even when the schema did not provide a negative enum value.
func TestConfirmationChoicesAreTheServers(t *testing.T) {
	token := canary.GitHubPAT("mcp-confirmation-state")
	packet := confirmationPacket(t, buttonSchema(), &token)
	r, err := ReadConfirmation(packet, confirmationBounds)
	if err != nil {
		t.Fatal(err)
	}
	defer r.ClearState()
	q := r.Questions[0]
	if q.ID != "decision" || q.Message != "Allow **this**?\nhttps://example.org/details" || q.Title != "Service title" || q.Description != "Service explanation" || q.FieldTitle != "Which choice?" || q.FieldDescription != "Choose explicitly." {
		t.Fatal("the question's text was changed or omitted")
	}
	for i, want := range []ConfirmationChoice{{Value: "ONCE", Label: "Only once"}, {Value: "FOREVER", Label: "Keep allowing"}, {Value: "NO", Label: "No"}} {
		if q.Choices[i] != want {
			t.Errorf("choice %d was changed", i)
		}
		got, err := r.InputResponses(map[string]ConfirmationAnswer{"decision": {Action: "accept", Choice: &i}})
		var response map[string]struct {
			Action  string            `json:"action"`
			Content map[string]string `json:"content"`
		}
		if err != nil || json.Unmarshal(got, &response) != nil || response["decision"].Action != "accept" || response["decision"].Content["answer"] != want.Value {
			t.Errorf("choice %d: wrong wire response, %v", i, err)
		}
	}
	got, err := r.InputResponses(map[string]ConfirmationAnswer{"decision": {Action: "decline"}})
	if err != nil || string(got) != `{"decision":{"action":"decline"}}` {
		t.Fatalf("refusal: %s, %v", got, err)
	}
	if len(r.Digest) != 32 {
		t.Fatal("missing question digest")
	}
	raw := r.StateForRequest()
	var echoed string
	if json.Unmarshal(raw, &echoed) != nil || echoed != token {
		t.Fatal("opaque state was changed")
	}
	clear(raw)
	for _, printed := range []string{fmt.Sprint(r), fmt.Sprintf("%+v", r), fmt.Sprintf("%#v", struct{ r *ConfirmationRound }{r})} {
		if strings.Contains(printed, token) {
			t.Fatal("formatting disclosed opaque state")
		}
	}
	shown, err := json.Marshal(r)
	if err != nil || strings.Contains(string(shown), token) {
		t.Fatal("JSON disclosed opaque state")
	}
	r.ClearState()
	if r.StateForRequest() != nil {
		t.Fatal("state was kept after clearing")
	}
}

// oneOf preserves its order and descriptions; no label is translated into a different value.
func TestConfirmationOneOfAndNoData(t *testing.T) {
	for _, schema := range []any{
		map[string]any{"type": "object", "required": []string{"choice"}, "properties": map[string]any{"choice": map[string]any{"type": "string", "oneOf": []any{
			map[string]any{"const": "second", "title": "Two", "description": "This second option"}, map[string]any{"const": "first", "title": "One"}}}}},
		map[string]any{"type": "object", "properties": map[string]any{}},
	} {
		r, err := ReadConfirmation(confirmationPacket(t, schema, nil), confirmationBounds)
		if err != nil {
			t.Fatal(err)
		}
		if r.StateForRequest() != nil {
			t.Fatal("invented state")
		}
		answer := ConfirmationAnswer{Action: "accept"}
		if r.Questions[0].Field != "" {
			zero := 0
			answer.Choice = &zero
			if got := r.Questions[0].Choices[0]; got.Value != "second" || got.Label != "Two" || got.Description != "This second option" {
				t.Fatal("oneOf was reordered or lost text")
			}
		}
		if _, err := r.InputResponses(map[string]ConfirmationAnswer{"decision": answer}); err != nil {
			t.Fatal(err)
		}
	}
}

// A yes or no is a choice, also an optional one or one with a suggestion. The sent answer has the schema's type, and the
// suggestion is never taken for an answer.
func TestConfirmationOfABooleanOrAnOptionalChoice(t *testing.T) {
	titled := []any{map[string]any{"const": false, "title": "Keep it"}, map[string]any{"const": true, "title": "Delete it"}}
	for name, tc := range map[string]struct {
		property map[string]any
		required bool
		labels   string
		second   string
	}{
		"boolean":             {map[string]any{"type": "boolean"}, true, "Yes|No", `false`},
		"optional boolean":    {map[string]any{"type": "boolean", "default": true}, false, "Yes|No", `false`},
		"titled boolean":      {map[string]any{"type": "boolean", "oneOf": titled}, true, "Keep it|Delete it", `true`},
		"optional choice":     {map[string]any{"type": "string", "enum": []string{"a", "b"}}, false, "a|b", `"b"`},
		"choice with default": {map[string]any{"type": "string", "enum": []string{"a", "b"}, "default": "a"}, true, "a|b", `"b"`},
	} {
		t.Run(name, func(t *testing.T) {
			schema := map[string]any{"type": "object", "properties": map[string]any{"field": tc.property}}
			if tc.required {
				schema["required"] = []string{"field"}
			}
			r, err := ReadConfirmation(confirmationPacket(t, schema, nil), confirmationBounds)
			if err != nil {
				t.Fatal(err)
			}
			if got := r.Questions[0].Choices[0].Label + "|" + r.Questions[0].Choices[1].Label; got != tc.labels {
				t.Fatal("labels", got)
			}
			if _, err := r.InputResponses(map[string]ConfirmationAnswer{"decision": {Action: "accept"}}); err == nil {
				t.Fatal("the suggestion was taken for an answer")
			}
			one := 1
			got, err := r.InputResponses(map[string]ConfirmationAnswer{"decision": {Action: "accept", Choice: &one}})
			if err != nil || string(got) != `{"decision":{"action":"accept","content":{"field":`+tc.second+`}}}` {
				t.Fatal("the answer doesn't match the schema", string(got), err)
			}
		})
	}
}

// Extra form data, URL navigation and ambiguous schemas never become guessed confirmation buttons.
func TestUnsupportedConfirmationIsNotGuessed(t *testing.T) {
	for name, schema := range map[string]any{
		"text entry":             map[string]any{"type": "object", "required": []string{"text"}, "properties": map[string]any{"text": map[string]any{"type": "string"}}},
		"two fields":             map[string]any{"type": "object", "properties": map[string]any{"a": map[string]any{"type": "string"}, "b": map[string]any{"type": "string"}}},
		"number":                 map[string]any{"type": "object", "required": []string{"a"}, "properties": map[string]any{"a": map[string]any{"type": "number"}}},
		"required elsewhere":     map[string]any{"type": "object", "required": []string{"b"}, "properties": map[string]any{"a": map[string]any{"type": "boolean"}}},
		"boolean as text":        map[string]any{"type": "object", "required": []string{"a"}, "properties": map[string]any{"a": map[string]any{"type": "boolean", "enum": []string{"true"}}}},
		"different label count":  map[string]any{"type": "object", "required": []string{"a"}, "properties": map[string]any{"a": map[string]any{"type": "string", "enum": []string{"a", "b"}, "enumNames": []string{"A"}}}},
		"repeated choice":        map[string]any{"type": "object", "required": []string{"a"}, "properties": map[string]any{"a": map[string]any{"type": "string", "enum": []string{"a", "a"}}}},
		"ambiguous alternatives": map[string]any{"type": "object", "required": []string{"a"}, "properties": map[string]any{"a": map[string]any{"type": "string", "enum": []string{"a"}, "oneOf": []any{map[string]any{"const": "a"}}}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadConfirmation(confirmationPacket(t, schema, nil), confirmationBounds); !IsError(err) {
				t.Fatalf("accepted unsupported schema: %v", err)
			}
		})
	}
	packet := confirmationPacket(t, buttonSchema(), nil)
	packet = []byte(strings.Replace(string(packet), `"mode":"form"`, `"mode":"url"`, 1))
	if _, err := ReadConfirmation(packet, confirmationBounds); !IsError(err) {
		t.Fatalf("URL question: %v", err)
	}
}

// Question limits name the bound instead of showing a shortened question. JSON ambiguity is refused too.
func TestConfirmationLimitsAndJSON(t *testing.T) {
	packet := confirmationPacket(t, buttonSchema(), nil)
	for name, limits := range map[string]ConfirmationLimits{
		"bytes":   {Bytes: len(packet) - 1, Questions: 16, Choices: 32},
		"choices": {Bytes: 1 << 20, Questions: 16, Choices: 2},
	} {
		_, err := ReadConfirmation(packet, limits)
		if !IsError(err) || !strings.Contains(err.Error(), "mcp_question_max_"+name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, raw := range []string{
		`{"resultType":"input_required","inputRequests":{}}`,
		`{"resultType":"input_required","inputRequests":{},"inputRequests":{}}`,
		`{"resultType":"input_required","inputRequests":{"x":{}}}`, string([]byte{0xff}),
	} {
		if _, err := ReadConfirmation([]byte(raw), confirmationBounds); !IsError(err) {
			t.Fatalf("invalid question: %v", err)
		}
	}
}

// A client can't inject a value, answer only part of a round, or treat a close/dismiss as an explicit refusal.
func TestConfirmationNeedsAnExactDecision(t *testing.T) {
	r, err := ReadConfirmation(confirmationPacket(t, buttonSchema(), nil), confirmationBounds)
	if err != nil {
		t.Fatal(err)
	}
	negative, large, zero := -1, 3, 0
	for _, answer := range []map[string]ConfirmationAnswer{
		nil, {"other": {Action: "decline"}}, {"decision": {Action: "accept"}},
		{"decision": {Action: "accept", Choice: &negative}}, {"decision": {Action: "accept", Choice: &large}},
		{"decision": {Action: "decline", Choice: &zero}}, {"decision": {Action: "cancel"}},
	} {
		if _, err := r.InputResponses(answer); err == nil {
			t.Fatal("guessed or accepted an incomplete decision")
		}
	}
}

// A constraint or explanatory field the client cannot preserve is refused, rather than silently discarded.
func TestConfirmationDoesNotIgnoreSchemaFields(t *testing.T) {
	for _, location := range []string{"object", "property", "alternative"} {
		t.Run(location, func(t *testing.T) {
			schema := buttonSchema()
			property := schema["properties"].(map[string]any)["answer"].(map[string]any)
			switch location {
			case "object":
				schema["allOf"] = []any{map[string]any{"not": map[string]any{}}}
			case "property":
				property["pattern"] = "^unexpected$"
			case "alternative":
				delete(property, "enum")
				delete(property, "enumNames")
				property["oneOf"] = []any{map[string]any{"const": "once", "title": "Once", "not": map[string]any{}}}
			}
			if _, err := ReadConfirmation(confirmationPacket(t, schema, nil), confirmationBounds); !IsError(err) {
				t.Fatalf("ignored schema fields: %v", err)
			}
		})
	}
}

// JSON null is not a string value or label; decoding it as an empty string would invent a different answer.
func TestConfirmationDoesNotTurnNullIntoAChoice(t *testing.T) {
	for _, replacement := range []struct{ old, new string }{
		{`"ONCE","FOREVER","NO"`, `null,"FOREVER","NO"`},
		{`"Only once","Keep allowing","No"`, `null,"Keep allowing","No"`},
	} {
		raw := confirmationPacket(t, buttonSchema(), nil)
		raw = []byte(strings.Replace(string(raw), replacement.old, replacement.new, 1))
		if _, err := ReadConfirmation(raw, confirmationBounds); !IsError(err) {
			t.Fatal("null became a choice")
		}
	}
}

// A server cannot exceed the round count or smuggle a non-string continuation token into a supported question.
func TestConfirmationBoundsTheWholeRound(t *testing.T) {
	packet := confirmationPacket(t, buttonSchema(), nil)
	var object map[string]json.RawMessage
	if err := json.Unmarshal(packet, &object); err != nil {
		t.Fatal(err)
	}
	var requests map[string]json.RawMessage
	if err := json.Unmarshal(object["inputRequests"], &requests); err != nil {
		t.Fatal(err)
	}
	requests["second"] = requests["decision"]
	raw, err := json.Marshal(requests)
	if err != nil {
		t.Fatal(err)
	}
	object["inputRequests"] = raw
	packet, err = json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	limits := confirmationBounds
	limits.Questions = 1
	if _, err := ReadConfirmation(packet, limits); !IsError(err) || !strings.Contains(err.Error(), "mcp_question_max_questions") {
		t.Fatalf("round count: %v", err)
	}
	for _, state := range []string{`null`, `{}`, `7`, `[]`, `true`} {
		object["requestState"] = json.RawMessage(state)
		packet, err = json.Marshal(object)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ReadConfirmation(packet, confirmationBounds); !IsError(err) {
			t.Fatalf("non-string state: %v", err)
		}
	}
}
