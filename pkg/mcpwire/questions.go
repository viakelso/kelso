// Package mcpwire carries a service's finite questions between the broker and the gateway. Opaque service state
// never belongs to these values; only the broker's sealed continuation holds it.
package mcpwire

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"unicode/utf8"

	"viakelso.com/kelso/pkg/grant"
)

const (
	Protocol         = 1
	MaxQuestionBytes = 64 << 10
	MaxQuestions     = 8
	MaxChoices       = 32
	MaxReplyBytes    = 8 << 10
)

// Choice preserves the service's words. Lifetime is unknown unless explicit service information or a documented
// connector declaration establishes it. Unknown is treated as lasting when deciding who may select it.
type Choice struct {
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
	Lifetime    string `json:"lifetime"` // once, lasting, unknown
	Memory      string `json:"memory,omitempty"`
}

// Question preserves every human-readable field of the accepted schema, and the original choice order. Wire values,
// property names and server request ids stay at the broker: a person selects an ordinal, never a reconstructed value.
type Question struct {
	Message          string   `json:"message"`
	Title            string   `json:"title,omitempty"`
	Description      string   `json:"description,omitempty"`
	FieldTitle       string   `json:"field_title,omitempty"`
	FieldDescription string   `json:"field_description,omitempty"`
	Choices          []Choice `json:"choices,omitempty"`
}

// Pending is inside the broker-owned input_required result envelope, which the execution receipt authenticates.
// A service's ordinary result is nested under result and therefore cannot impersonate this envelope.
type Pending struct {
	V              int        `json:"v"`
	Continuation   string     `json:"continuation"`
	QuestionDigest string     `json:"question_digest"`
	Deadline       int64      `json:"deadline"` // Unix milliseconds; the service's deadline or an explicitly marked local timeout
	LocalTimeout   bool       `json:"local_timeout"`
	Live           bool       `json:"live,omitempty"` // bound to the executing broker run by the gateway
	Questions      []Question `json:"questions"`
}

// Answer selects an original question's choice by its zero-based position. Decline is the protocol's refusal,
// distinct from any service-supplied choice whose words happen to say no. A no-content confirmation has no Choice.
type Answer struct {
	Action string `json:"action"` // accept or decline
	Choice *int   `json:"choice,omitempty"`
}

// Reply is an exact person's response, or a request for the result of that response. Both are authenticated by the
// fresh grant's reply hash; retrieval cannot dispatch a tool and names the previously committed response hash.
type Reply struct {
	V              int      `json:"v"`
	Mode           string   `json:"mode"` // answer or result
	Continuation   string   `json:"continuation"`
	QuestionDigest string   `json:"question_digest"`
	Answers        []Answer `json:"answers,omitempty"`
	AnswerDigest   string   `json:"answer_digest,omitempty"`
}

var errShape = errors.New("mcp: invalid service question or answer")

func identifier(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}
func digest(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func strict(raw []byte, limit int, dst any) error {
	if len(raw) == 0 || len(raw) > limit || !utf8.Valid(raw) {
		return errShape
	}
	if _, err := grant.JSONHash(raw); err != nil {
		return errShape
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return errShape
	}
	return nil
}

func (p Pending) Validate() error {
	if p.V != Protocol || !identifier(p.Continuation) || !digest(p.QuestionDigest) || p.Deadline <= 0 || len(p.Questions) == 0 || len(p.Questions) > MaxQuestions {
		return errShape
	}
	for _, q := range p.Questions {
		if len(q.Choices) > MaxChoices {
			return errShape
		}
		for _, c := range q.Choices {
			if !slices.Contains([]string{"once", "lasting", "unknown"}, c.Lifetime) {
				return errShape
			}
		}
	}
	return nil
}

// ReadPending accepts only the broker-owned top-level envelope. An ordinary nested service result is not pending.
func ReadPending(raw []byte) (*Pending, error) {
	var envelope struct {
		Pending *Pending `json:"input_required"`
	}
	if err := strict(raw, MaxQuestionBytes, &envelope); err != nil || envelope.Pending == nil {
		return nil, errShape
	}
	if err := envelope.Pending.Validate(); err != nil {
		return nil, err
	}
	return envelope.Pending, nil
}
func (p Pending) Encode() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(struct {
		Pending Pending `json:"input_required"`
	}{p})
	if err != nil || len(raw) > MaxQuestionBytes {
		return nil, errShape
	}
	return raw, nil
}

func (r Reply) Validate() error {
	if r.V != Protocol || !identifier(r.Continuation) || !digest(r.QuestionDigest) {
		return errShape
	}
	switch r.Mode {
	case "result":
		if len(r.Answers) != 0 || !digest(r.AnswerDigest) {
			return errShape
		}
	case "answer":
		if r.AnswerDigest != "" || len(r.Answers) == 0 || len(r.Answers) > MaxQuestions {
			return errShape
		}
		for _, a := range r.Answers {
			if a.Action != "accept" && a.Action != "decline" || a.Choice != nil && (a.Action != "accept" || *a.Choice < 0 || *a.Choice >= MaxChoices) {
				return errShape
			}
		}
	default:
		return errShape
	}
	return nil
}
func ReadReply(raw []byte) (Reply, error) {
	var r Reply
	if err := strict(raw, MaxReplyBytes, &r); err != nil {
		return Reply{}, err
	}
	return r, r.Validate()
}
func (r Reply) Encode() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > MaxReplyBytes {
		return nil, errShape
	}
	return raw, nil
}

// CheckAnswer binds the response to the exact round and all its questions, without interpreting a choice's label.
func (p Pending) CheckAnswer(r Reply) error {
	if p.Validate() != nil || r.Validate() != nil || r.Mode != "answer" || p.Continuation != r.Continuation || p.QuestionDigest != r.QuestionDigest || len(p.Questions) != len(r.Answers) {
		return errShape
	}
	for i, a := range r.Answers {
		q := p.Questions[i]
		if a.Action == "decline" {
			continue
		}
		if len(q.Choices) == 0 {
			if a.Choice != nil {
				return errShape
			}
		} else if a.Choice == nil || *a.Choice >= len(q.Choices) {
			return errShape
		}
	}
	return nil
}
