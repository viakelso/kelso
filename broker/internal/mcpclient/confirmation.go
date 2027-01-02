package mcpclient

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"unicode/utf8"

	"viakelso.com/kelso/pkg/grant"
)

// ConfirmationLimits bound a round before any of its questions is shown. Excess is refused, never truncated.
type ConfirmationLimits struct {
	Bytes     int
	Questions int
	Choices   int
}

// ConfirmationChoice is one value and its label, in the order the server gave. Description is also the server's text.
type ConfirmationChoice struct {
	Value       string
	Label       string
	Description string
}

// ConfirmationQuestion is a confirmation that needs no data entry. Field is the property the wire uses for its choice;
// an empty Field is a confirmation with no content. Boolean: the values are JSON's true and false. None of the text is
// trusted formatting.
type ConfirmationQuestion struct {
	ID               string
	Message          string
	Title            string
	Description      string
	Field            string
	FieldTitle       string
	FieldDescription string
	Boolean          bool
	Choices          []ConfirmationChoice
}

// ConfirmationRound is a server's input requests. Its opaque state is kept separately from what a person sees, so JSON
// encoding or formatting this value cannot give a caller the token that continues the service's call.
type ConfirmationRound struct {
	Questions []ConfirmationQuestion
	Digest    []byte
	RequestID int
	state     func() json.RawMessage
	material  func() json.RawMessage
}

// StateForRequest returns an owned copy of the opaque JSON string, or nil when the server sent none. It is echoed or
// sealed, never interpreted. The caller must not log it and clears the copy when it is no longer needed.
func (r *ConfirmationRound) StateForRequest() json.RawMessage {
	if r == nil || r.state == nil {
		return nil
	}
	return slices.Clone(r.state())
}

// ClearState forgets the private token after it has been sealed or sent.
func (r *ConfirmationRound) ClearState() {
	if r != nil && r.state != nil {
		clear(r.state())
		r.state = nil
	}
	if r != nil && r.material != nil {
		clear(r.material())
		r.material = nil
	}
}

func confirmationError(reason string) error {
	return &Error{Sent: true, Confirmation: true, Reason: reason}
}

// ReadConfirmation accepts only finite confirmation choices, not general form entry or URL navigation. It keeps all
// human-readable schema fields and the server's choice order, and hashes the complete input requests, not a projection.
func ReadConfirmation(raw json.RawMessage, limits ConfirmationLimits) (*ConfirmationRound, error) {
	if limits.Bytes <= 0 || limits.Questions <= 0 || limits.Choices <= 0 {
		return nil, confirmationError("invalid confirmation limits")
	}
	if len(raw) > limits.Bytes {
		return nil, confirmationError("mcp_question_max_bytes exceeded")
	}
	if !utf8.Valid(raw) {
		return nil, confirmationError("confirmation is not UTF-8")
	}
	if _, err := grant.JSONHash(raw); err != nil {
		return nil, confirmationError("confirmation JSON is invalid")
	}
	var result struct {
		Type     string                     `json:"resultType"`
		Requests map[string]json.RawMessage `json:"inputRequests"`
		State    json.RawMessage            `json:"requestState"`
	}
	if json.Unmarshal(raw, &result) != nil || result.Type != resultInputRequired || len(result.Requests) == 0 {
		return nil, confirmationError("confirmation requests are missing")
	}
	if len(result.Requests) > limits.Questions {
		return nil, confirmationError("mcp_question_max_questions exceeded")
	}
	material := slices.Clone(raw)
	r := &ConfirmationRound{material: func() json.RawMessage { return material }}
	complete := false
	defer func() {
		if !complete {
			r.ClearState()
		}
	}()
	if result.State != nil {
		if len(result.State) < 2 || result.State[0] != '"' || !json.Valid(result.State) {
			return nil, confirmationError("confirmation state is not a string")
		}
		state := slices.Clone(result.State)
		r.state = func() json.RawMessage { return state }
	}
	requests, err := json.Marshal(result.Requests)
	if err != nil {
		return nil, confirmationError("confirmation requests are invalid")
	}
	if r.Digest, err = grant.JSONHash(requests); err != nil {
		return nil, confirmationError("confirmation requests are invalid")
	}
	for _, id := range slices.Sorted(maps.Keys(result.Requests)) {
		if id == "" {
			return nil, confirmationError("confirmation request id is empty")
		}
		q, err := readConfirmationQuestion(id, result.Requests[id], limits.Choices)
		if err != nil {
			return nil, err
		}
		r.Questions = append(r.Questions, q)
	}
	complete = true
	return r, nil
}

func confirmationSchema(raw json.RawMessage, value any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(value)
}

func readConfirmationQuestion(id string, raw json.RawMessage, maxChoices int) (ConfirmationQuestion, error) {
	var request struct {
		Method string `json:"method"`
		Params struct {
			Mode    *string         `json:"mode"`
			Message string          `json:"message"`
			Schema  json.RawMessage `json:"requestedSchema"`
		} `json:"params"`
	}
	bad := func() (ConfirmationQuestion, error) {
		return ConfirmationQuestion{}, confirmationError("confirmation schema is not supported")
	}
	if json.Unmarshal(raw, &request) != nil || request.Method != "elicitation/create" {
		return bad()
	}
	if request.Params.Mode != nil && *request.Params.Mode != "form" {
		return ConfirmationQuestion{}, confirmationError("elicitation kind is not supported")
	}
	var schema struct {
		Schema               string                     `json:"$schema"`
		AdditionalProperties *bool                      `json:"additionalProperties"`
		Type                 string                     `json:"type"`
		Title                string                     `json:"title"`
		Description          string                     `json:"description"`
		Properties           map[string]json.RawMessage `json:"properties"`
		Required             []string                   `json:"required"`
	}
	if confirmationSchema(request.Params.Schema, &schema) != nil || schema.Type != "object" || len(schema.Properties) > 1 {
		return bad()
	}
	q := ConfirmationQuestion{ID: id, Message: request.Params.Message, Title: schema.Title, Description: schema.Description}
	if len(schema.Properties) == 0 {
		if len(schema.Required) != 0 || q.Message == "" && q.Title == "" {
			return bad()
		}
		return q, nil
	}
	for field, property := range schema.Properties {
		// An optional field is answered too: who accepts chooses.
		if field == "" || len(schema.Required) > 1 || len(schema.Required) == 1 && schema.Required[0] != field {
			return bad()
		}
		var p struct {
			Type        string            `json:"type"`
			Title       string            `json:"title"`
			Description string            `json:"description"`
			Default     json.RawMessage   `json:"default"` // the service's suggestion, which the client never selects
			Enum        []json.RawMessage `json:"enum"`
			EnumNames   []*string         `json:"enumNames"`
			OneOf       []struct {
				Const       json.RawMessage `json:"const"`
				Title       string          `json:"title"`
				Description string          `json:"description"`
			} `json:"oneOf"`
		}
		if confirmationSchema(property, &p) != nil || p.Type != "string" && p.Type != "boolean" || len(p.Enum) > 0 && len(p.OneOf) > 0 {
			return bad()
		}
		q.Field, q.FieldTitle, q.FieldDescription, q.Boolean = field, p.Title, p.Description, p.Type == "boolean"
		if len(p.Enum) > maxChoices || len(p.OneOf) > maxChoices {
			return ConfirmationQuestion{}, confirmationError("mcp_question_max_choices exceeded")
		}
		if len(p.Enum) > 0 {
			if len(p.EnumNames) != 0 && len(p.EnumNames) != len(p.Enum) {
				return bad()
			}
			for i, raw := range p.Enum {
				value, label, ok := q.value(raw)
				if !ok {
					return bad()
				}
				if len(p.EnumNames) > 0 {
					if p.EnumNames[i] == nil {
						return bad()
					}
					label = *p.EnumNames[i]
				}
				q.Choices = append(q.Choices, ConfirmationChoice{Value: value, Label: label})
			}
		} else {
			if len(p.EnumNames) != 0 {
				return bad()
			}
			for _, choice := range p.OneOf {
				value, label, ok := q.value(choice.Const)
				if !ok {
					return bad()
				}
				if choice.Title != "" {
					label = choice.Title
				}
				q.Choices = append(q.Choices, ConfirmationChoice{Value: value, Label: label, Description: choice.Description})
			}
			if q.Boolean && len(q.Choices) == 0 {
				q.Choices = []ConfirmationChoice{{Value: "true", Label: "Yes"}, {Value: "false", Label: "No"}}
			}
		}
	}
	if len(q.Choices) == 0 || q.Message == "" && q.FieldTitle == "" && q.Title == "" {
		return bad()
	}
	for i, c := range q.Choices {
		if c.Label == "" {
			return bad()
		}
		for _, before := range q.Choices[:i] {
			if before.Value == c.Value {
				return bad()
			}
		}
	}
	return q, nil
}

// value reads one value of the question's type, and the label it has without a title.
func (q *ConfirmationQuestion) value(raw json.RawMessage) (value, label string, ok bool) {
	if q.Boolean {
		switch string(raw) {
		case "true":
			return "true", "Yes", true
		case "false":
			return "false", "No", true
		}
		return "", "", false
	}
	var s *string
	if json.Unmarshal(raw, &s) != nil || s == nil {
		return "", "", false
	}
	return *s, *s, true
}

// ConfirmationAnswer is an explicit decision about one question. Choice is its zero-based position, not text supplied
// by a caller. Refusal is the protocol's decline action, which is available without an invented service choice.
type ConfirmationAnswer struct {
	Action string
	Choice *int
}

// InputResponses makes only the server's requested fields and values. Every question in the round must have an explicit
// decision; an absent or extra answer, or a label supplied instead of a choice, is not filled in by the client.
func (r *ConfirmationRound) InputResponses(answers map[string]ConfirmationAnswer) (json.RawMessage, error) {
	if r == nil || len(r.Questions) == 0 || len(answers) != len(r.Questions) {
		return nil, fmt.Errorf("mcp: every confirmation needs a decision")
	}
	result := map[string]any{}
	for _, q := range r.Questions {
		a, ok := answers[q.ID]
		if !ok {
			return nil, fmt.Errorf("mcp: a confirmation decision is missing")
		}
		switch a.Action {
		case "decline":
			if a.Choice != nil {
				return nil, fmt.Errorf("mcp: refusal has no choice")
			}
			result[q.ID] = map[string]any{"action": "decline"}
		case "accept":
			content := map[string]any{}
			if q.Field != "" {
				if a.Choice == nil || *a.Choice < 0 || *a.Choice >= len(q.Choices) {
					return nil, fmt.Errorf("mcp: confirmation choice is invalid")
				}
				value := q.Choices[*a.Choice].Value
				if content[q.Field] = value; q.Boolean {
					content[q.Field] = value == "true"
				}
			} else if a.Choice != nil {
				return nil, fmt.Errorf("mcp: confirmation has no choice field")
			}
			result[q.ID] = map[string]any{"action": "accept", "content": content}
		default:
			return nil, fmt.Errorf("mcp: confirmation action is invalid")
		}
	}
	return json.Marshal(result)
}

// MaterialForStorage is an owned private copy for the broker's sealed record, never for a tunnel or a log. The
// request id is stored beside it and restored only after the record's binding and current authorization are checked.
func (r *ConfirmationRound) MaterialForStorage() json.RawMessage {
	if r == nil || r.material == nil {
		return nil
	}
	return slices.Clone(r.material())
}
