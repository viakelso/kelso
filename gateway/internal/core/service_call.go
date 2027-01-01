package core

import (
	"context"
	"sync"

	"viakelso.com/kelso/pkg/mcpwire"
)

const ServiceCallJournalMaxBytes = 8 << 20

// ServiceQuestion holds only the broker's checked display and origin. It is private call state, never an agent's
// output. The gateway seals it together with the operation journal before publishing an approval id.
type ServiceQuestion struct {
	Broker  BrokerID
	Run     int64
	Slot    string
	Pending mcpwire.Pending
}

// ServiceCall is present only while executing an operation that can be held for a person's response. Reply and
// Approval are set by the decision executor after its fresh checks; ordinary callers cannot set them through input.
type ServiceCall struct {
	Journal  *CallJournal
	Reply    []byte
	Approval ApprovalID
	mu       sync.Mutex
	question func() *ServiceQuestion
}

func (s *ServiceCall) Hold(q ServiceQuestion) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.question == nil {
		s.question = func() *ServiceQuestion { return &q }
	}
}
func (s *ServiceCall) Question() *ServiceQuestion {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.question == nil {
		return nil
	}
	return s.question()
}

type serviceCallKey struct{}

func WithServiceCall(ctx context.Context, call *ServiceCall) context.Context {
	return WithCallJournal(context.WithValue(ctx, serviceCallKey{}, call), call.Journal)
}
func ServiceCallFrom(ctx context.Context) *ServiceCall {
	call, _ := ctx.Value(serviceCallKey{}).(*ServiceCall)
	return call
}

// ServiceHold belongs to a trusted runtime result, not a requester-supplied input. Version is zero for a new
// interrupted call and the last sealed version for a further round. Payload includes its bounded operation journal.
type ServiceHold struct {
	Question         ServiceQuestion
	OriginalApproval ApprovalID
	Version          int64
	Payload          []byte
}

type ServiceQuestionChoice struct {
	Index       int    `json:"index"` // original zero-based choice position
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
	Lifetime    string `json:"lifetime"`
	Memory      string `json:"memory,omitempty"`
	Available   bool   `json:"available"`
	Reason      string `json:"reason,omitempty"`
}
type ServiceQuestionForm struct {
	Message          string                  `json:"message"`
	Title            string                  `json:"title,omitempty"`
	Description      string                  `json:"description,omitempty"`
	FieldTitle       string                  `json:"field_title,omitempty"`
	FieldDescription string                  `json:"field_description,omitempty"`
	Choices          []ServiceQuestionChoice `json:"choices"`
	AcceptAvailable  bool                    `json:"accept_available"`
	AcceptReason     string                  `json:"accept_reason,omitempty"`
}

// ServiceQuestionView is available only to an eligible human or their authorized approval app. All service text
// is display escaped and must be rendered as plain text; the original ordinals distinguish identical labels.
type ServiceQuestionView struct {
	Continuation     string                `json:"continuation"`
	QuestionDigest   string                `json:"question_digest"`
	DisplayDigest    string                `json:"display_digest"`
	Questions        []ServiceQuestionForm `json:"questions"`
	Deadline         int64                 `json:"deadline"`
	LocalTimeout     bool                  `json:"local_timeout"`
	OriginalApproval ApprovalID            `json:"original_approval,omitempty"`
	Escapes          []string              `json:"escapes,omitempty"`
}

// ServiceClaim is trusted execution state, never an API response. Payload and Reply are opened only for the call
// executor, which checks current access, policy and the content's origin before using either.
type ServiceClaim struct {
	Recover bool  // resume a dead executor through result-only lookup of any uncertain step
	Settled bool  // the ordinary approval already ended; the interrupted call still needs its own outcome
	Refusal error // current authorization refused; the trusted executor records that end without dispatch
	Broker  BrokerID
	Origin  Origin
	Claimed
	Payload          []byte
	Reply            []byte
	Version          int64
	Executor         string
	OriginalApproval ApprovalID
	Declined         bool
}

type ServiceStoredResult struct {
	Payload      []byte
	Origin       Origin
	Status       string
	Code, Detail string
}

const ServiceQuestionEndedCode = "service_question_ended"
